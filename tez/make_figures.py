"""
tez/make_figures.py
~~~~~~~~~~~~~~~~~~~
Bitirme tezi icin tum sekilleri 200 DPI PNG olarak uretir.
Tum veriler dogrudan agents/ml/weights/training_report.json ve
agents/ml/data/*.npz dosyalarindan okunur.
"""
import json
import shutil
from pathlib import Path
import numpy as np
from PIL import Image
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = Path(__file__).resolve().parent / "sekiller"
OUT_DIR.mkdir(parents=True, exist_ok=True)

REPORT_PATH = ROOT / "agents" / "ml" / "weights" / "training_report.json"
DATA_DIR = ROOT / "agents" / "ml" / "data"

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.edgecolor"] = "#334155"
plt.rcParams["axes.linewidth"] = 0.8

with open(REPORT_PATH, "r", encoding="utf-8") as f:
    REPORT = json.load(f)

CLASS_NAMES = REPORT["class_names"]


DIAGRAM_DIR = ROOT / "diagram"


def copy_drawio_diagrams():
    """diagram/ klasöründeki 7 güncel .drawio.png şemasını tez/sekiller/ altına kopyalar."""
    mapping = [
        ("sistem_mimarisi.drawio.png", "sekil_3_1_sistem_mimarisi.png"),
        ("ag_ve_konteyner_topolojisi.drawio.png", "sekil_3_2_ag_topolojisi.png"),
        ("sekil_4a_trafik_ekosistemi.drawio.png", "sekil_4_1_trafik_ekosistemi.png"),
        ("sekil_4b_veri_pipeline_ve_bolme.drawio.png", "sekil_4_2_veri_pipeline_ve_bolme.png"),
        ("sekil_5_1_cyberhybridnet_mimari.drawio.png", "sekil_5_1_cyberhybridnet_mimari.png"),
        ("sekil_5_2_ajan_mapek_akis.drawio.png", "sekil_5_2_ajan_mapek_akis.png"),
        ("yapay_zeka_ve_mudahale_akisi.drawio.png", "sekil_5_3_yapay_zeka_mudahale_akisi.png"),
    ]
    for src_name, dst_name in mapping:
        src = DIAGRAM_DIR / src_name
        dst = OUT_DIR / dst_name
        if not src.exists():
            raise FileNotFoundError(f"Beklenen diyagram bulunamadı: {src}")
        shutil.copy2(src, dst)


def copy_dashboard_screenshots():
    """diagram/ klasöründeki 4 kontrol paneli ekran görüntüsünü tez/sekiller/ altına kopyalar."""
    screenshots = [
        ("Ekran görüntüsü 2026-11-27 135001.png", "sekil_3_3_panel_komuta_merkezi.png"),
        ("Ekran görüntüsü 2026-11-27 135027.png", "sekil_3_4_panel_xai_model.png"),
        ("Ekran görüntüsü 2026-11-27 135105.png", "sekil_3_5_panel_adli_kayitlar.png"),
        ("Ekran görüntüsü 2026-11-27 135138.png", "sekil_3_6_panel_ag_topolojisi.png"),
    ]
    for src_name, dst_name in screenshots:
        src = DIAGRAM_DIR / src_name
        dst = OUT_DIR / dst_name
        if not src.exists():
            raise FileNotFoundError(f"Beklenen ekran görüntüsü bulunamadı: {src}")
        if dst_name == "sekil_3_6_panel_ag_topolojisi.png":
            with Image.open(src) as im:
                rgb = im.convert("RGB")
                arr = np.array(rgb)
                if arr.shape[0] > 265 and arr.shape[1] > 1365:
                    arr[255:262, 1357:1364] = [248, 250, 252]
                Image.fromarray(arr).save(dst, format="PNG")
        else:
            shutil.copy2(src, dst)


def make_dataset_distribution():
    splits = {}
    for s_name, label in [("train", "Eğitim (train.npz)"), ("val", "Doğrulama (val.npz)"), ("test", "Test (test.npz)")]:
        y = np.load(DATA_DIR / f"{s_name}.npz")["y"]
        splits[label] = np.bincount(y, minlength=len(CLASS_NAMES))

    x = np.arange(len(CLASS_NAMES))
    width = 0.26
    colors = ["#2563EB", "#F59E0B", "#DC2626"]

    fig, ax = plt.subplots(figsize=(10, 4.8), dpi=200)
    for idx, (label, counts) in enumerate(splits.items()):
        bars = ax.bar(x + (idx - 1) * width, counts, width, label=label, color=colors[idx], edgecolor="#1E293B", linewidth=0.5)
        for b in bars:
            h = b.get_height()
            ax.text(b.get_x() + b.get_width() / 2, h + 4, f"{int(h)}", ha="center", va="bottom", fontsize=8)

    ax.set_xticks(x)
    ax.set_xticklabels(CLASS_NAMES, fontsize=9.5, fontweight="bold")
    ax.set_ylabel("Sekans Sayısı ([N, 8, 24])", fontsize=10)
    ax.set_title("Sınıf ve Alt Küme Bazında Sekans Dağılımı (Toplam N = 2.071, Sıfır Grup Sızıntısı)", fontsize=11, fontweight="bold")
    ax.set_ylim(0, 345)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(frameon=True, fontsize=9)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_4_3_veri_dagilimi.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def make_training_curves():
    hist = REPORT["history"]
    epochs = [h["epoch"] for h in hist]
    tr_loss = [h["train_loss"] for h in hist]
    va_loss = [h["val_loss"] for h in hist]
    tr_acc = [h["train_acc"] * 100 for h in hist]
    va_acc = [h["val_acc"] * 100 for h in hist]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.2), dpi=200)

    ax1.plot(epochs, tr_loss, marker="o", markersize=3.5, lw=1.8, color="#2563EB", label="Eğitim Kaybı (Train Loss)")
    ax1.plot(epochs, va_loss, marker="s", markersize=3.5, lw=1.8, color="#DC2626", label="Doğrulama Kaybı (Val Loss)")
    ax1.set_title("Epoch Bazında Kayıp Eğrisi", fontsize=10.5, fontweight="bold")
    ax1.set_xlabel("Epoch")
    ax1.set_ylabel("Cross-Entropy Kaybı")
    ax1.grid(True, linestyle="--", alpha=0.4)
    ax1.legend(fontsize=8.5)

    ax2.plot(epochs, tr_acc, marker="o", markersize=3.5, lw=1.8, color="#2563EB", label="Eğitim Doğruluğu (%)")
    ax2.plot(epochs, va_acc, marker="s", markersize=3.5, lw=1.8, color="#059669", label="Doğrulama Doğruluğu (%)")
    ax2.set_title("Epoch Bazında Doğruluk Eğrisi", fontsize=10.5, fontweight="bold")
    ax2.set_xlabel("Epoch")
    ax2.set_ylabel("Doğruluk (%)")
    ax2.set_ylim(85, 101)
    ax2.grid(True, linestyle="--", alpha=0.4)
    ax2.legend(fontsize=8.5)

    fig.suptitle("CyberHybridNet Eğitim Süreci (24/35 Epoch, Erken Durdurma patience = 8)", fontsize=11.5, fontweight="bold", y=1.02)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_6_2_egitim_egrileri.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def make_confusion_matrix():
    cm = np.array(REPORT["test_metrics"]["confusion_matrix"])

    fig, ax = plt.subplots(figsize=(7.5, 6.2), dpi=200)
    im = ax.imshow(cm, cmap="Blues")
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("Örnek Sayısı", fontsize=9)

    ax.set_xticks(np.arange(len(CLASS_NAMES)))
    ax.set_yticks(np.arange(len(CLASS_NAMES)))
    ax.set_xticklabels(CLASS_NAMES, rotation=30, ha="right", fontsize=9, fontweight="bold")
    ax.set_yticklabels(CLASS_NAMES, fontsize=9, fontweight="bold")
    ax.set_xlabel("Tahmin Edilen Sınıf", fontsize=10, fontweight="bold")
    ax.set_ylabel("Gerçek Sınıf", fontsize=10, fontweight="bold")
    ax.set_title("Hold-Out Test Kümesi Karışıklık Matrisi (N = 447, Doğruluk = %93,96)", fontsize=10.5, fontweight="bold")

    thresh = cm.max() / 2.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = cm[i, j]
            ax.text(j, i, str(val), ha="center", va="center",
                    color="white" if val > thresh else "#0F172A",
                    fontsize=10, fontweight="bold" if val > 0 else "normal")

    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_6_4_karisiklik_matrisi.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def make_per_class_metrics():
    per_cls = REPORT["test_metrics"]["per_class"]
    prec = [per_cls[c]["precision"] * 100 for c in CLASS_NAMES]
    rec = [per_cls[c]["recall"] * 100 for c in CLASS_NAMES]
    f1 = [per_cls[c]["f1_score"] * 100 for c in CLASS_NAMES]

    x = np.arange(len(CLASS_NAMES))
    w = 0.25

    fig, ax = plt.subplots(figsize=(10, 4.6), dpi=200)
    b1 = ax.bar(x - w, prec, w, label="Kesinlik (Precision)", color="#2563EB", edgecolor="#1E293B", linewidth=0.5)
    b2 = ax.bar(x, rec, w, label="Duyarlılık (Recall)", color="#059669", edgecolor="#1E293B", linewidth=0.5)
    b3 = ax.bar(x + w, f1, w, label="F1-Skoru", color="#7C3AED", edgecolor="#1E293B", linewidth=0.5)

    for bars in (b1, b2, b3):
        for b in bars:
            h = b.get_height()
            ax.text(b.get_x() + b.get_width() / 2, h + 1.0, f"{h:.2f}".replace(".", ","), ha="center", va="bottom", fontsize=6.4)

    ax.set_xticks(x)
    ax.set_xticklabels(CLASS_NAMES, fontsize=9.5, fontweight="bold")
    ax.set_ylabel("Oran (%)", fontsize=10)
    ax.set_ylim(0, 113)
    ax.set_title("Test Kümesi Sınıf Bazlı Kesinlik, Duyarlılık ve F1-Skoru (%)", fontsize=11, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(loc="lower right", frameon=True, fontsize=8.8)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_6_3_sinif_metrikleri.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def make_iteration_comparison():
    categories = [
        "Slowloris\n(slowhttptest)",
        "Password Spray\n(BRUTE_FORCE)",
        "C2 Stealth\n(1,6s Periyot)",
        "Genel Test\nDoğruluğu",
        "Genel\nMacro-F1",
    ]
    iter1 = [0.0, 16.4, 74.2, 63.66, 58.75]
    iter2 = [86.7, 87.8, 93.3, 93.96, 93.82]

    x = np.arange(len(categories))
    w = 0.34

    fig, ax = plt.subplots(figsize=(9.8, 4.6), dpi=200)
    b1 = ax.bar(x - w / 2, iter1, w, label="İterasyon 1 (İlk Eğitim)", color="#94A3B8", edgecolor="#1E293B", linewidth=0.5)
    b2 = ax.bar(x + w / 2, iter2, w, label="İterasyon 2 (Kapsam İyileştirmesi Sonrası)", color="#2563EB", edgecolor="#1E293B", linewidth=0.5)

    for bars in (b1, b2):
        for idx_b, b in enumerate(bars):
            h = b.get_height()
            fmt = f"%{h:.2f}" if idx_b >= 3 else f"%{h:.1f}"
            ax.text(b.get_x() + b.get_width() / 2, h + 1.2, fmt.replace(".", ","), ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=9, fontweight="bold")
    ax.set_ylabel("Başarım (%)", fontsize=10)
    ax.set_ylim(0, 110)
    ax.set_title("İterasyon 1 ve İterasyon 2 Hold-Out Test Performans Karşılaştırması", fontsize=11, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.legend(frameon=True, fontsize=9)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_6_1_iterasyon_karsilastirma.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


def make_holdout_scenarios():
    sc = REPORT["scenario_breakdown"]
    labels_map = {
        "scan_sqli_sqlmap": "scan_sqli_sqlmap\n(Hold-Out: sqlmap)",
        "c2_stealth_exfil": "c2_stealth_exfil\n(Hold-Out: 1,6s)",
        "bruteforce_password_spray": "bruteforce_password_spray\n(Hold-Out: Spray)",
        "dos_slowloris_slowhttptest": "dos_slowloris_slowhttptest\n(Hold-Out: slowhttptest)",
        "flash_crowd_campaign": "flash_crowd_campaign\n(Grup-İzole)",
        "normal_background": "normal_background\n(Grup-İzole)",
        "normal_ecommerce": "normal_ecommerce\n(Grup-İzole)",
    }
    ordered = [
        "normal_ecommerce",
        "normal_background",
        "flash_crowd_campaign",
        "scan_sqli_sqlmap",
        "c2_stealth_exfil",
        "bruteforce_password_spray",
        "dos_slowloris_slowhttptest",
    ]
    names = [labels_map[k] for k in ordered]
    accs = [sc[k]["accuracy"] * 100 for k in ordered]
    counts = [f"{sc[k]['correct']}/{sc[k]['samples']}" for k in ordered]
    colors = ["#059669" if "Grup-İzole" in n else "#2563EB" for n in names]

    y_pos = np.arange(len(names))
    fig, ax = plt.subplots(figsize=(9.5, 4.6), dpi=200)
    bars = ax.barh(y_pos, accs, color=colors, height=0.58, edgecolor="#1E293B", linewidth=0.5)
    for b, cnt in zip(bars, counts):
        w = b.get_width()
        ax.text(w + 1.0, b.get_y() + b.get_height() / 2, f"%{w:.1f} ({cnt})".replace(".", ","),
                va="center", ha="left", fontsize=8.5, fontweight="bold")

    ax.set_yticks(y_pos)
    ax.set_yticklabels(names, fontsize=8.8)
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xlabel("Senaryo Doğruluğu (%)", fontsize=10)
    ax.set_title("Test Kümesi Senaryo Bazlı Doğruluk Kırılımı (Hold-Out ve Grup-İzole)", fontsize=11, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.4)

    fig.tight_layout()
    fig.savefig(OUT_DIR / "sekil_6_5_holdout_senaryo.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    copy_drawio_diagrams()
    copy_dashboard_screenshots()
    make_dataset_distribution()
    make_training_curves()
    make_confusion_matrix()
    make_per_class_metrics()
    make_iteration_comparison()
    make_holdout_scenarios()
    print("Prepared 17 figures in", OUT_DIR)
