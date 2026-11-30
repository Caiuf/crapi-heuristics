import numpy as np
from collections import OrderedDict, deque
from datetime import datetime, timedelta
from typing import Optional

class ZScoreVolumetricDetector:
    def __init__(
        self,
        window_size: int = 12,
        min_warmup_samples: int = 6,
        threshold: float = 3.5,
        min_mad: float = 2.5,
        min_spike_delta: int = 12,
        general_hard_cap: int = 80,
        auth_hard_cap: int = 15,
        bola_unique_uri_cap: int = 20,
        max_tracked_ips: int = 10000
    ):
        """
        window_size: Quantidade de janelas de 1 minuto no histórico por IP.
        min_warmup_samples: Amostras mínimas para estabilizar a Mediana/MAD antes de ativar o bloqueio dinâmico.
        threshold: Limiar do Modified Z-Score (3.5).
        min_mad: Piso mínimo de dispersão (MAD Floor) para evitar falsos positivos em tráfego de baixa volumetria.
        min_spike_delta: Aumento mínimo absoluto (req/min acima da mediana) para caracterizar pico anômalo.
        general_hard_cap: Teto absoluto (Hard Limit) de req/min para endpoints comuns.
        auth_hard_cap: Teto absoluto estrito para rotas críticas (/login, /auth, /otp).
        bola_unique_uri_cap: Máximo de URIs/IDs distintos acessados pelo mesmo IP em 1 minuto (BOLA/IDOR).
        """
        self.window_size = window_size
        self.min_warmup_samples = min_warmup_samples
        self.threshold = threshold
        self.min_mad = min_mad
        self.min_spike_delta = min_spike_delta
        self.general_hard_cap = general_hard_cap
        self.auth_hard_cap = auth_hard_cap
        self.bola_unique_uri_cap = bola_unique_uri_cap

        self.max_tracked_ips = max_tracked_ips
        self.history: OrderedDict[str, deque[int]] = OrderedDict()
        self.realtime_timestamps: OrderedDict[str, deque[datetime]] = OrderedDict()
        self.realtime_uris: OrderedDict[str, OrderedDict[str, datetime]] = OrderedDict()
        self._streaming_window_start: OrderedDict[str, datetime] = OrderedDict()
        self._streaming_window_count: OrderedDict[str, int] = OrderedDict()

    def _touch_ip_lru(self, ip: str) -> None:
        if ip in self.history:
            self.history.move_to_end(ip)
        else:
            if len(self.history) >= self.max_tracked_ips:
                oldest_ip, _ = self.history.popitem(last=False)
                self.realtime_timestamps.pop(oldest_ip, None)
                self.realtime_uris.pop(oldest_ip, None)
                self._streaming_window_start.pop(oldest_ip, None)
                self._streaming_window_count.pop(oldest_ip, None)
            self.history[ip] = deque(maxlen=self.window_size)

    def _is_sensitive_endpoint(self, endpoint: str) -> bool:
        sensitive_keywords = ("/login", "/auth", "/token", "/otp", "/password", "/signup")
        return any(kw in endpoint.lower() for kw in sensitive_keywords)

    def register_and_count_streaming(self, ip: str, timestamp: datetime, endpoint: str) -> tuple[int, int]:
        self._touch_ip_lru(ip)
        if ip not in self.realtime_timestamps:
            self.realtime_timestamps[ip] = deque()
            self.realtime_uris[ip] = OrderedDict()

        cutoff = timestamp - timedelta(seconds=60)

        ts_deque = self.realtime_timestamps[ip]
        while ts_deque and ts_deque[0] < cutoff:
            ts_deque.popleft()
        ts_deque.append(timestamp)

        uri_map = self.realtime_uris[ip]
        while uri_map:
            oldest_uri, oldest_ts = next(iter(uri_map.items()))
            if oldest_ts < cutoff:
                uri_map.popitem(last=False)
            else:
                break
        if endpoint in uri_map:
            uri_map.move_to_end(endpoint)
        uri_map[endpoint] = timestamp

        return len(ts_deque), len(uri_map)

    def analyze_traffic(
        self,
        ip: str,
        current_req_count: Optional[int] = None,
        endpoint: str = "/",
        timestamp: Optional[datetime] = None,
        unique_uris_count: int = 1
    ) -> dict:
        streaming_mode = current_req_count is None
        ts = timestamp or datetime.now() if streaming_mode else None

        if streaming_mode:
            current_req_count, unique_uris_count = self.register_and_count_streaming(ip, ts, endpoint)
            win_start = self._streaming_window_start.get(ip)
            if win_start is None:
                self._streaming_window_start[ip] = ts
                self._streaming_window_count[ip] = 0
            elif ts - win_start >= timedelta(seconds=60):
                self.history[ip].append(self._streaming_window_count.get(ip, 0))
                self._streaming_window_start[ip] = ts
                self._streaming_window_count[ip] = 0

        # SUBCAMADA V1: Hard Limit Estático (Ativo desde a 1ª requisição - evita Cold Start Poisoning)
        hard_cap = self.auth_hard_cap if self._is_sensitive_endpoint(endpoint) else self.general_hard_cap
        if current_req_count > hard_cap:
            return {
                "is_anomalous": True,
                "z_score": float("inf"),
                "reason": f"Hard Cap Excedido: {current_req_count} req/min > limite estático ({hard_cap}) para '{endpoint}'"
            }

        # SUBCAMADA V2: Heurística Comportamental para BOLA/IDOR
        if unique_uris_count > self.bola_unique_uri_cap:
            return {
                "is_anomalous": True,
                "z_score": float("inf"),
                "reason": f"Possível Enumeração BOLA/IDOR: {unique_uris_count} recursos distintos acessados em 1 min (limite: {self.bola_unique_uri_cap})"
            }

        # Mantém o estado do IP sob política LRU O(1) limitada a max_tracked_ips
        self._touch_ip_lru(ip)

        # SUBCAMADA V3: Modified Z-Score Calibrado com MAD Floor e Delta Mínimo
        ip_history = self.history[ip]
        if len(ip_history) < self.min_warmup_samples:
            if streaming_mode:
                self._streaming_window_count[ip] = self._streaming_window_count.get(ip, 0) + 1
            else:
                ip_history.append(current_req_count)
            return {
                "is_anomalous": False,
                "z_score": 0.0,
                "reason": f"Baseline em formação ({len(ip_history)}/{self.min_warmup_samples} amostras dentro do Hard Cap)"
            }

        arr = np.asarray(ip_history, dtype=np.float64)
        median = float(np.median(arr))
        raw_mad = float(np.median(np.abs(arr - median)))

        # Aplica o Piso de Dispersão (MAD Floor) para evitar divisão por variância residual em contagens discretas
        effective_mad = max(raw_mad, self.min_mad)
        delta = current_req_count - median
        if effective_mad == 0.0:
            modified_z_score = float("inf") if delta > 0 else 0.0
        else:
            modified_z_score = 0.6745 * delta / effective_mad

        # Só considera anomalia dinâmica se superar o Z-Score limiar E o delta mínimo absoluto de requisições
        is_anomalous = bool(modified_z_score > self.threshold and delta >= self.min_spike_delta)

        # Atualiza a janela deslizante apenas com tráfego normal validado
        if not is_anomalous:
            if streaming_mode:
                self._streaming_window_count[ip] = self._streaming_window_count.get(ip, 0) + 1
            else:
                ip_history.append(current_req_count)

        return {
            "is_anomalous": is_anomalous,
            "z_score": round(modified_z_score, 2) if np.isfinite(modified_z_score) else modified_z_score,
            "reason": (
                f"Modified Z-Score {modified_z_score:.2f} excedeu limiar {self.threshold} "
                f"(Atual={current_req_count}, Mediana={median:.1f}, MAD_Efetivo={effective_mad:.1f})"
                if is_anomalous else "Normal"
            )
        }