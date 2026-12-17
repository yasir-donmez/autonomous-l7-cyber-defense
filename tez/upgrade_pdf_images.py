"""
tez/upgrade_pdf_images.py
~~~~~~~~~~~~~~~~~~~~~~~~~
Word'ün PDF dışa aktarımında 200 DPI'ya düşürdüğü şekil görsellerini,
sayfa düzenini veya metni değiştirmeden doğrudan PDF içindeki aktif XObject
görüntülerini tez/sekiller/*.png kaynaklarının tam doğal çözünürlüğüyle
(5K/4K kayıpsız PNG; saat yönünün tersine 90° döndürülmüş tam sayfa
şekiller dahil) değiştirir.
"""
import io
import os
import re
from pathlib import Path
from typing import List

import fitz
from PIL import Image

TEZ_DIR = Path(__file__).resolve().parent
BOLUM_DIR = TEZ_DIR / "bolumler"
IN_PDF = TEZ_DIR / "Bitirme_Tezi_Yasir_Donmez.pdf"
FALLBACK_PDF = TEZ_DIR / "Bitirme_Tezi_Yasir_Donmez_HD.pdf"


def collect_ordered_figure_paths() -> List[Path]:
    paths: List[Path] = []
    for md_file in sorted(BOLUM_DIR.glob("*.md")):
        txt = md_file.read_text(encoding="utf-8")
        for m in re.finditer(r"^!\[[^\]]*\]\(([^)]+)\)$", txt, flags=re.M):
            img_path = (BOLUM_DIR / m.group(1).strip()).resolve()
            if not img_path.exists():
                raise FileNotFoundError(f"Kaynak görsel bulunamadı: {img_path}")
            paths.append(img_path)
    return paths


def to_lossless_rgb_png_bytes(img_path: Path, rotate_ccw90: bool = False) -> bytes:
    with Image.open(img_path) as im:
        if rotate_ccw90:
            im = im.rotate(90, expand=True)
        if im.mode in ("RGBA", "LA") or ("transparency" in im.info):
            rgba = im.convert("RGBA")
            bg = Image.new("RGB", rgba.size, (255, 255, 255))
            bg.paste(rgba, mask=rgba.split()[3])
            out_im = bg
        else:
            out_im = im.convert("RGB")
        buf = io.BytesIO()
        out_im.save(buf, format="PNG", optimize=False)
        return buf.getvalue()


def upgrade_pdf_images(pdf_path: Path = IN_PDF) -> Path:
    if not pdf_path.exists():
        raise FileNotFoundError(f"PDF bulunamadı: {pdf_path}")

    fig_paths = collect_ordered_figure_paths()
    doc = fitz.open(str(pdf_path))

    pdf_imgs = []
    for pno in range(len(doc)):
        for info in doc[pno].get_image_info(xrefs=True):
            pdf_imgs.append((pno, info["xref"], info["width"], info["height"]))

    if len(pdf_imgs) != len(fig_paths):
        raise RuntimeError(
            f"PDF içindeki aktif görsel sayısı ({len(pdf_imgs)}) ile tez şekil sayısı ({len(fig_paths)}) eşleşmiyor!"
        )

    for idx, ((pno, xref, pw, ph), fig_path) in enumerate(zip(pdf_imgs, fig_paths), 1):
        with Image.open(fig_path) as src_im:
            sw, sh = src_im.size
        rotate_ccw90 = (pw < ph) and (sw > sh)
        eff_w, eff_h = (sh, sw) if rotate_ccw90 else (sw, sh)
        pdf_ar = pw / max(ph, 1)
        src_ar = eff_w / max(eff_h, 1)
        if abs(pdf_ar - src_ar) > 0.03:
            raise ValueError(
                f"En-boy oranı uyuşmazlığı (Şekil #{idx}): PDF={pw}x{ph} ({pdf_ar:.3f}) vs {fig_path.name}={eff_w}x{eff_h} ({src_ar:.3f})"
            )

        png_bytes = to_lossless_rgb_png_bytes(fig_path, rotate_ccw90=rotate_ccw90)
        doc[pno].replace_image(xref, stream=png_bytes)
        rot_tag = " [90° CCW]" if rotate_ccw90 else ""
        print(f"  [{idx:02d}/17] S.{pno + 1}: {pw}x{ph} -> {eff_w}x{eff_h}{rot_tag} ({fig_path.name})")

    tmp_pdf = TEZ_DIR / "_tmp_hd_upgrade.pdf"
    doc.save(str(tmp_pdf), garbage=4, deflate=True)
    doc.close()

    try:
        os.replace(str(tmp_pdf), str(pdf_path))
        if FALLBACK_PDF.exists():
            FALLBACK_PDF.unlink()
        print(f"Upgraded PDF saved directly to {pdf_path}")
        return pdf_path
    except PermissionError:
        os.replace(str(tmp_pdf), str(FALLBACK_PDF))
        print(f"PermissionError on {pdf_path}; saved HD PDF to {FALLBACK_PDF}")
        return FALLBACK_PDF


if __name__ == "__main__":
    upgrade_pdf_images()
