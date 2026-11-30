"""
plot_generator.py - Gerador determinístico de figuras acadêmicas (300 DPI) para o Capítulo 4 do TCC.
Gera:
  1. fig1_estudo_ablacao.png (Eficácia vs. Latência Sub-ms no Estudo de Ablação)
  2. fig2_calibracao_csic2010.png (Evolução FPR, Recall e F1-Score: Piso MAD, CSIC 2010 e Holdout Out-of-Sample)
  3. fig3_matrizes_confusao.png (Matrizes de Confusão: Sintético crAPI, CSIC 2010 Calibração e Holdout Cego)
"""
import matplotlib.pyplot as plt
import numpy as np


def generate_tcc_figures() -> None:
    plt.rcParams.update({
        "font.family": "sans-serif",
        "font.size": 10,
        "axes.edgecolor": "#333333",
        "axes.linewidth": 0.8
    })

    # =========================================================================
    # FIGURA 2 DO TCC: Estudo de Ablação (Eficácia vs. Latência)
    # =========================================================================
    modes = [
        "1ª Barreira\n(volumetric_only)",
        "2ª Barreira\n(payload_only)",
        "Pipeline Completo\n(full Fail-Fast)"
    ]
    recall_vals = [55.0, 45.0, 100.0]
    f1_vals = [70.97, 62.07, 100.0]
    lat_mean = [0.0525, 0.1467, 0.2163]
    lat_p99 = [0.1211, 0.2802, 0.3886]

    x = np.arange(len(modes))
    width = 0.32

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.5), dpi=300)

    rects1 = ax1.bar(x - width / 2, recall_vals, width, label="Recall (%)", color="#1f77b4")
    rects2 = ax1.bar(x + width / 2, f1_vals, width, label="F1-Score (%)", color="#2ca02c")
    ax1.set_ylabel("Percentual (%)")
    ax1.set_title("A) Eficácia Discriminativa no Estudo de Ablação")
    ax1.set_xticks(x)
    ax1.set_xticklabels(modes)
    ax1.set_ylim(0, 118)
    ax1.grid(axis="y", linestyle="--", alpha=0.5)
    ax1.legend(loc="upper left")
    ax1.bar_label(rects1, fmt="%.1f%%", padding=3, fontsize=8)
    ax1.bar_label(rects2, fmt="%.2f%%", padding=3, fontsize=8)

    rects3 = ax2.bar(x - width / 2, lat_mean, width, label="Latência Média (ms)", color="#ff7f0e")
    rects4 = ax2.bar(x + width / 2, lat_p99, width, label="Latência P99 (ms)", color="#d62728")
    ax2.set_ylabel("Tempo de Inspeção (ms)")
    ax2.set_title("B) Sobrecarga Computacional por Camada (Sub-ms)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(modes)
    ax2.set_ylim(0, 0.46)
    ax2.grid(axis="y", linestyle="--", alpha=0.5)
    ax2.legend(loc="upper left")
    ax2.bar_label(rects3, fmt="%.4f", padding=3, fontsize=8)
    ax2.bar_label(rects4, fmt="%.4f", padding=3, fontsize=8)

    plt.tight_layout()
    plt.savefig("fig1_estudo_ablacao.png", dpi=300)
    plt.close()

    # =========================================================================
    # FIGURA 3 DO TCC: Evolução da Calibração, CSIC 2010 e Holdout Out-of-Sample
    # =========================================================================
    scenarios = [
        "Exp. 1a: Ingênuo\n(mad=0, Δ=0, w=2)",
        "Exp. 1b: s/ MAD\n(mad=0, Δ=0, w=6)",
        "Exp. 3: CSIC 2010\n(Pré-Ajuste)",
        "Exp. 3: CSIC 2010\n(Calib. N=1.000)",
        "Exp. 3: Holdout\n(N=30.067 Cego)"
    ]
    fpr_s = [19.67, 1.00, 0.00, 0.00, 0.01]
    rec_s = [100.00, 100.00, 59.50, 96.00, 96.93]
    f1_s = [53.05, 95.69, 74.61, 97.96, 98.44]

    x2 = np.arange(len(scenarios))
    w2 = 0.26

    fig2, ax = plt.subplots(figsize=(10.6, 4.9), dpi=300)
    b1 = ax.bar(x2 - w2, fpr_s, w2, label="FPR (%)", color="#d62728")
    b2 = ax.bar(x2, rec_s, w2, label="Recall (%)", color="#1f77b4")
    b3 = ax.bar(x2 + w2, f1_s, w2, label="F1-Score (%)", color="#2ca02c")

    ax.set_ylabel("Percentual (%)")
    ax.set_title("Impacto da Calibração Estatística (Piso MAD) e Léxica (CSIC 2010 e Holdout Out-of-Sample)")
    ax.set_xticks(x2)
    ax.set_xticklabels(scenarios, fontsize=9)
    ax.set_ylim(0, 124)
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="upper center", ncol=3, frameon=True)
    ax.bar_label(b1, fmt="%.2f%%", padding=3, fontsize=7.5)
    ax.bar_label(b2, fmt="%.2f%%", padding=3, fontsize=7.5)
    ax.bar_label(b3, fmt="%.2f%%", padding=3, fontsize=7.5)

    plt.tight_layout()
    plt.savefig("fig2_calibracao_csic2010.png", dpi=300)
    plt.close()

    # =========================================================================
    # FIGURA 4 DO TCC: Matrizes de Confusão (Padrão Visual UniCEUB em 300 DPI)
    # =========================================================================
    cm_synthetic = np.array([[900, 0], [0, 100]])
    cm_csic_cal = np.array([[800, 0], [8, 192]])
    cm_csic_holdout = np.array([[18503, 1], [355, 11208]])

    fig3, axes = plt.subplots(1, 3, figsize=(13.2, 4.2), dpi=300)
    titles = [
        "A) Sintético crAPI (N=1.000)\nFPR=0,00% | Rec=100,0% | F1=100,0%",
        "B) CSIC 2010 Calibração (N=1.000)\nFPR=0,00% | Rec=96,0% | F1=97,96%",
        "C) CSIC 2010 Holdout Cego (N=30.067)\nFPR=0,01% | Rec=96,93% | F1=98,44%"
    ]

    for ax_cm, cm, title in zip(axes, [cm_synthetic, cm_csic_cal, cm_csic_holdout], titles):
        im = ax_cm.imshow(cm, interpolation="nearest", cmap="viridis")
        ax_cm.set_title(title, fontsize=9.2, pad=10)
        fig3.colorbar(im, ax=ax_cm, fraction=0.046, pad=0.04)

        classes = ["0 (Normal)", "1 (Anômalo)"]
        ax_cm.set_xticks([0, 1])
        ax_cm.set_yticks([0, 1])
        ax_cm.set_xticklabels(classes, fontsize=8.5)
        ax_cm.set_yticklabels(classes, fontsize=8.5)
        ax_cm.set_ylabel("Rótulo Real (True label)", fontsize=9)
        ax_cm.set_xlabel("Decisão do Motor (Predicted label)", fontsize=9)

        thresh = cm.max() / 2.0
        for i in range(2):
            for j in range(2):
                ax_cm.text(
                    j, i, format(cm[i, j], "d"),
                    ha="center", va="center",
                    fontsize=11, fontweight="bold",
                    color="#222222" if cm[i, j] > thresh else "white"
                )

    plt.tight_layout()
    plt.savefig("fig3_matrizes_confusao.png", dpi=300)
    plt.close()

    print("Figuras geradas com sucesso: 'fig1_estudo_ablacao.png', 'fig2_calibracao_csic2010.png' e 'fig3_matrizes_confusao.png'.")


if __name__ == "__main__":
    generate_tcc_figures()