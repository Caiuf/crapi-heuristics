import unittest
from datetime import datetime, timedelta

from core_engine import APIHeuristicEngine
from mock_generator import generate_labeled_crapi_dataset
from payload_detector import PayloadAnomalyDetector
from zscore_detector import ZScoreVolumetricDetector


class TestZScoreVolumetricDetector(unittest.TestCase):
    def test_lru_eviction_and_recency_order(self):
        detector = ZScoreVolumetricDetector(max_tracked_ips=5)
        for i in range(1, 8):
            res = detector.analyze_traffic(f"10.0.0.{i}", current_req_count=5, endpoint="/profile")
            self.assertFalse(res["is_anomalous"])

        self.assertEqual(len(detector.history), 5)
        self.assertEqual(list(detector.history.keys()), [f"10.0.0.{i}" for i in range(3, 8)])

        # Reacessa o IP mais antigo (10.0.0.3) para movê-lo ao final da fila LRU
        detector.analyze_traffic("10.0.0.3", current_req_count=5, endpoint="/profile")
        # Novo IP deve evictar 10.0.0.4 (agora o menos recentemente usado), preservando 10.0.0.3
        detector.analyze_traffic("10.0.0.8", current_req_count=5, endpoint="/profile")
        self.assertIn("10.0.0.3", detector.history)
        self.assertNotIn("10.0.0.4", detector.history)

    def test_v1_v2_blocks_do_not_allocate_history_in_aggregated_mode(self):
        detector = ZScoreVolumetricDetector(max_tracked_ips=10)
        res_v1 = detector.analyze_traffic("192.168.1.99", current_req_count=200, endpoint="/identity/api/auth/login")
        self.assertTrue(res_v1["is_anomalous"])
        self.assertNotIn("192.168.1.99", detector.history)

        res_v2 = detector.analyze_traffic("192.168.1.100", current_req_count=25, endpoint="/orders/1", unique_uris_count=30)
        self.assertTrue(res_v2["is_anomalous"])
        self.assertNotIn("192.168.1.100", detector.history)

    def test_streaming_60s_window_consolidation_and_v3_spike_detection(self):
        detector = ZScoreVolumetricDetector(max_tracked_ips=10)
        t0 = datetime(2026, 11, 30, 12, 0, 0)

        # 7 janelas de 1 minuto (8 req/min cada) consolidam 6 janelas completas no histórico (warm-up)
        for minute in range(7):
            for req_idx in range(8):
                ts = t0 + timedelta(minutes=minute, seconds=req_idx * 5)
                res = detector.analyze_traffic("10.1.1.1", current_req_count=None, endpoint="/api/items", timestamp=ts)
                self.assertFalse(res["is_anomalous"], f"Anomalia inesperada no warm-up: {res}")

        self.assertEqual(len(detector.history["10.1.1.1"]), 6)

        # Na 8ª janela, pico de 25 req/min (< hard cap 80, mas > mediana 8 + delta 12 e Z > 3.5)
        spike_detected = False
        for req_idx in range(25):
            ts = t0 + timedelta(minutes=7, seconds=req_idx)
            res = detector.analyze_traffic("10.1.1.1", current_req_count=None, endpoint="/api/items", timestamp=ts)
            if res["is_anomalous"] and "Modified Z-Score" in res["reason"]:
                spike_detected = True
                break
        self.assertTrue(spike_detected, "Subcamada V3 não disparou no modo streaming durante pico volumétrico.")

    def test_streaming_bola_uri_expiration(self):
        detector = ZScoreVolumetricDetector(bola_unique_uri_cap=5)
        t0 = datetime(2026, 11, 30, 12, 0, 0)

        for i in range(5):
            res = detector.analyze_traffic("10.2.2.2", current_req_count=None, endpoint=f"/orders/{i}", timestamp=t0 + timedelta(seconds=i))
            self.assertFalse(res["is_anomalous"])

        res_bola = detector.analyze_traffic("10.2.2.2", current_req_count=None, endpoint="/orders/5", timestamp=t0 + timedelta(seconds=5))
        self.assertTrue(res_bola["is_anomalous"])
        self.assertIn("BOLA/IDOR", res_bola["reason"])

        # Após > 60 s, URIs antigas devem expirar em O(1) amortizado
        res_after = detector.analyze_traffic("10.2.2.2", current_req_count=None, endpoint="/orders/100", timestamp=t0 + timedelta(seconds=70))
        self.assertFalse(res_after["is_anomalous"])
        self.assertEqual(len(detector.realtime_uris["10.2.2.2"]), 1)

    def test_zero_mad_without_floor_does_not_raise_division_error(self):
        detector = ZScoreVolumetricDetector(min_warmup_samples=3, min_mad=0.0, min_spike_delta=0)
        for _ in range(3):
            res = detector.analyze_traffic("10.3.3.3", current_req_count=10, endpoint="/api/items")
            self.assertFalse(res["is_anomalous"])

        # Tráfego constante -> raw_mad == 0.0; delta > 0 não deve lançar ZeroDivisionError nem OverflowError
        res_spike = detector.analyze_traffic("10.3.3.3", current_req_count=11, endpoint="/api/items")
        self.assertTrue(res_spike["is_anomalous"])
        self.assertEqual(res_spike["z_score"], float("inf"))

        res_same = detector.analyze_traffic("10.3.3.3", current_req_count=10, endpoint="/api/items")
        self.assertFalse(res_same["is_anomalous"])
        self.assertEqual(res_same["z_score"], 0.0)


class TestPayloadAnomalyDetector(unittest.TestCase):
    def setUp(self):
        self.detector = PayloadAnomalyDetector()

    def test_sql_dml_and_probing_vectors_detected(self):
        vectors = [
            "benchmark( 1000000, md5(1))",
            "convert((select 1), char)",
            "concat('a','b')",
            "extractvalue('1', concat(0x7e, version()))",
            "updatexml('1', concat(0x7e, database()), 1)",
            "sleep(5)",
            "select id from users",
            "pg_sleep(5)",
            "waitfor delay '0:0:5'",
        ]
        for vec in vectors:
            payload = f'{{"name": "{vec}", "email": "user@crapi.local"}}'
            res = self.detector.analyze_payload(payload)
            self.assertTrue(res["is_anomalous"], f"Falha ao detectar vetor SQLi: {vec}")

    def test_hard_negatives_produce_zero_false_positives(self):
        benign_inputs = [
            "Please select the best mechanic for my car maintenance",
            "I want to update my contact address in the system",
            "Order #1042 was delivered on time",
            "My vehicle mileage is > 50000 km",
            "Contact support from Monday to Friday",
            "Benchmark performance report 2026",
            "Converted PDF file attached",
            "Concatenate strings in documentation",
            "Sleep well tonight",
        ]
        for text in benign_inputs:
            payload = f'{{"name": "{text}", "email": "user@crapi.local"}}'
            res = self.detector.analyze_payload(payload)
            self.assertFalse(res["is_anomalous"], f"Falso positivo em texto benigno: {text} -> {res}")

    def test_json_bomb_recursion_error_and_max_depth_p0(self):
        # Payload com profundidade extrema que aciona RecursionError em json.loads()
        deep_bomb = "[" * 1500 + "]" * 1500
        res_rec = self.detector.analyze_payload(deep_bomb, endpoint_type="none")
        self.assertTrue(res_rec["is_anomalous"])
        self.assertEqual(res_rec["score"], 10)

        # Profundidade 9 (> max_depth=8) deve ser bloqueada na Subcamada P0
        depth_9 = '{"a":' * 9 + "1" + "}" * 9
        res_d9 = self.detector.analyze_payload(depth_9, endpoint_type="none")
        self.assertTrue(res_d9["is_anomalous"])
        self.assertIn("Profundidade máxima", res_d9["reason"])

        # Profundidade 8 (== max_depth=8) deve ser aceita
        depth_8 = '{"a":' * 8 + "1" + "}" * 8
        res_d8 = self.detector.analyze_payload(depth_8, endpoint_type="none")
        self.assertFalse(res_d8["is_anomalous"])


class TestEndToEndPipeline(unittest.TestCase):
    def test_synthetic_dataset_full_pipeline_accuracy(self):
        df = generate_labeled_crapi_dataset(seed=42)
        engine = APIHeuristicEngine()
        fp = fn = 0
        for _, row in df.iterrows():
            res = engine.inspect_request(
                ip=row["ip"],
                current_req_count=row["req_count"],
                payload_str=row["payload"],
                endpoint=row["endpoint"],
                endpoint_type=row["endpoint_type"],
                unique_uris_count=row["unique_uris"],
                headers=row["headers"],
            )
            pred = 0 if res["is_allowed"] else 1
            if row["y_true"] == 0 and pred == 1:
                fp += 1
            elif row["y_true"] == 1 and pred == 0:
                fn += 1

        self.assertEqual(fp, 0)
        self.assertEqual(fn, 0)


if __name__ == "__main__":
    unittest.main()
