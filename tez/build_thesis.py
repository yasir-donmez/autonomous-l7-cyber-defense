"""
tez/build_thesis.py
~~~~~~~~~~~~~~~~~~~
Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği Bölümü'nün resmi
'MS WORD Bitirme Projesi Şablonu v1.docx' şablonunu temel alarak
tez/bolumler/*.md dosyalarını birebir şablon kurallarına uygun biçimde
tez/Bitirme_Tezi_Yasir_Donmez.docx dosyasına derler.
"""
import copy
import io
import re
from pathlib import Path
from typing import List, Optional, Tuple

from PIL import Image

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT, WD_TAB_LEADER
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Pt, RGBColor

TEZ_DIR = Path(__file__).resolve().parent
BOLUM_DIR = TEZ_DIR / "bolumler"
TEMPLATE_DOCX = TEZ_DIR / "MS WORD Bitirme Projesi Şablonu v1.docx"
OUT_DOCX = TEZ_DIR / "Bitirme_Tezi_Yasir_Donmez.docx"
FALLBACK_DOCX = TEZ_DIR / "Bitirme_Tezi_Yasir_Donmez_Guncel.docx"

ROTATE_FULLPAGE_FIGURES = {
    "sekil_3_1_sistem_mimarisi.png",
    "sekil_4_1_trafik_ekosistemi.png",
    "sekil_4_2_veri_pipeline_ve_bolme.png",
    "sekil_5_1_cyberhybridnet_mimari.png",
    "sekil_5_2_ajan_mapek_akis.png",
    "sekil_5_3_yapay_zeka_mudahale_akisi.png",
}

THESIS_TITLE_TR = "Otonom L7 Siber Savunma ve Mikroservis Güvenlik Mimarisi"
THESIS_TITLE_EN = "Autonomous L7 Cyber Defense and Microservice Security Architecture"
AUTHOR_NAME = "Yasir DÖNMEZ"
STUDENT_ID = "250541120"
ADVISOR_NAME = "Prof. Dr. Resul DAŞ"
DELIVERY_MONTH_YEAR = "HAZİRAN - 2026"
DELIVERY_DATE_PLACEHOLDER = "..... . ..... . 2026"

LOWER_WORDS = {"ve", "veya", "ile", "için", "da", "de", "ile", "ki"}
EXACT_TOKENS = {
    "L7": "L7",
    "L2": "L2",
    "L3": "L3",
    "L4": "L4",
    "HTTP": "HTTP",
    "HTTPS": "HTTPS",
    "JSON": "JSON",
    "REST": "REST",
    "API": "API",
    "YAML": "YAML",
    "SQLI": "SQLi",
    "XSS": "XSS",
    "OWASP": "OWASP",
    "C2": "C2",
    "DOS": "DoS",
    "DDOS": "DDoS",
    "JWT": "JWT",
    "TTL": "TTL",
    "XAI": "XAI",
    "MAPE-K": "MAPE-K",
    "1D-CNN": "1D-CNN",
    "BILSTM": "BiLSTM",
    "CYBERHYBRIDNET": "CyberHybridNet",
    "FASTAPI": "FastAPI",
    "NGINX": "Nginx",
    "DOCKER": "Docker",
    "NEXT.JS": "Next.js",
    "HOLD-OUT": "Hold-Out",
    "FLASH": "Flash",
    "CROWD": "Crowd",
    "ITERASYON": "İterasyon",
    "GUARDRAIL": "Guardrail",
    "SYSTEMSTATE": "SystemState",
    "PYDANTIC": "Pydantic",
    "VERIFY": "Verify",
    "OBSERVER": "Observer",
    "EXECUTOR": "Executor",
    "PYTORCH": "PyTorch",
    "IP": "IP",
    "NAT": "NAT",
    "ID": "ID",
    "CV": "CV",
    "RPS": "RPS",
    "SSH": "SSH",
    "DNS": "DNS",
    "TLS": "TLS",
    "IDS": "IDS",
    "IPS": "IPS",
    "LLM": "LLM",
    "REACT": "ReAct",
    "APP-NET": "app-net",
}

SYMBOLS_LIST: List[Tuple[str, str]] = [
    ("CV", "Ardışık istek zaman aralıkları varyasyon katsayısı (σ / μ)"),
    ("H(U)", "İstek URI dizesinin Shannon bilgi entropisi (bit)"),
    ("K", "Bir üç saniyelik pencerede analiz edilen aktif istemci sayısı"),
    ("N", "Veri kümesindeki toplam sekans veya örnek sayısı"),
    ("p", "Modelin tahmin ettiği sınıf güven olasılığı (softmax skoru)"),
    ("S_val", "Erken durdurma için kullanılan bileşik doğrulama ölçütü"),
    ("w_c", "Sınıf dengesizliğini gidermek için hesaplanan çapraz entropi ağırlığı"),
    ("αₜ", "t. zaman adımına atanan toplamsal zamansal dikkat ağırlığı (t = 1..8)"),
    ("Δt", "Aynı istemciden gelen ardışık iki HTTP isteği arasındaki süre (sn)"),
    ("μ", "Eğitim kümesinden hesaplanan öznitelik ortalaması"),
    ("σ", "Eğitim kümesinden hesaplanan öznitelik standart sapması"),
]


def tr_lower(text: str) -> str:
    return text.replace("I", "ı").replace("İ", "i").lower()


def tr_upper_char(ch: str) -> str:
    if ch == "i":
        return "İ"
    if ch == "ı":
        return "I"
    return ch.upper()


def tr_capitalize_word(word: str) -> str:
    if not word:
        return word
    return tr_upper_char(word[0]) + tr_lower(word[1:])


def to_turkish_title_case(raw: str) -> str:
    """Tamamı büyük harfli tez başlıklarını Türkçeye ve teknik kısaltmalara uygun Title Case yapar."""
    tokens = raw.strip().split()
    out: List[str] = []
    for idx, tok in enumerate(tokens):
        m = re.match(r"^([(\"'`]*)(.*?)([)\"',.:;!?]*)$", tok)
        prefix, core, suffix = (m.group(1), m.group(2), m.group(3)) if m else ("", tok, "")
        if not core:
            out.append(tok)
            continue

        # Backtick veya parantez içi semboller korunur
        upper_ascii = core.replace("İ", "I").replace("ı", "I").upper()
        if core in EXACT_TOKENS.values():
            converted = core
        elif upper_ascii in EXACT_TOKENS:
            converted = EXACT_TOKENS[upper_ascii]
        elif "-" in core and all(
            (p.replace("İ", "I").replace("ı", "I").upper() in EXACT_TOKENS or p.isdigit())
            for p in core.split("-")
        ):
            converted = "-".join(
                EXACT_TOKENS.get(p.replace("İ", "I").replace("ı", "I").upper(), p)
                for p in core.split("-")
            )
        elif "/" in core:
            converted = "/".join(
                EXACT_TOKENS.get(p.replace("İ", "I").replace("ı", "I").upper(), tr_capitalize_word(p))
                for p in core.split("/")
            )
        elif core.isdigit():
            converted = core
        elif idx > 0 and tr_lower(core) in LOWER_WORDS:
            converted = tr_lower(core)
        elif core != core.upper() and core != tr_lower(core):
            # Karma büyük/küçük harf zaten anlamlı ise (ör. CyberHybridNet, Slowloris) koru
            converted = core
        else:
            converted = tr_capitalize_word(core)

        out.append(f"{prefix}{converted}{suffix}")
    return " ".join(out)


def set_run_font(
    run,
    font_name: str = "Times New Roman",
    size_pt: Optional[float] = None,
    bold: Optional[bool] = None,
    italic: Optional[bool] = None,
    color_rgb: Optional[RGBColor] = None,
) -> None:
    run.font.name = font_name
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if qn(attr) in rFonts.attrib:
            del rFonts.attrib[qn(attr)]
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rFonts.set(qn("w:eastAsia"), font_name)

    if size_pt is not None:
        run.font.size = Pt(size_pt)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color_rgb is not None:
        run.font.color.rgb = color_rgb


def clean_style_fonts_and_color(
    style,
    font_name: str = "Times New Roman",
    size_pt: Optional[float] = None,
    bold: Optional[bool] = None,
    italic: Optional[bool] = None,
    color_hex: str = "000000",
    small_caps: Optional[bool] = None,
) -> None:
    """Resmi şablondaki tema fontu/rengi artıklarını temizleyerek Times New Roman uygular."""
    style.font.name = font_name
    if size_pt is not None:
        style.font.size = Pt(size_pt)
    if bold is not None:
        style.font.bold = bold
    if italic is not None:
        style.font.italic = italic
    if small_caps is not None:
        style.font.small_caps = small_caps
    style.font.color.rgb = RGBColor.from_string(color_hex)

    rPr = style.element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
        if qn(attr) in rFonts.attrib:
            del rFonts.attrib[qn(attr)]
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rFonts.set(qn("w:eastAsia"), font_name)

    col_el = rPr.find(qn("w:color"))
    if col_el is not None:
        for attr in ("w:themeColor", "w:themeShade", "w:themeTint"):
            if qn(attr) in col_el.attrib:
                del col_el.attrib[qn(attr)]
        col_el.set(qn("w:val"), color_hex)


def set_style_num_pr(style, num_id: int, ilvl: Optional[int] = None) -> None:
    pPr = style.element.get_or_add_pPr()
    old = pPr.find(qn("w:numPr"))
    if old is not None:
        pPr.remove(old)
    numPr = OxmlElement("w:numPr")
    if ilvl is not None:
        il = OxmlElement("w:ilvl")
        il.set(qn("w:val"), str(ilvl))
        numPr.append(il)
    ni = OxmlElement("w:numId")
    ni.set(qn("w:val"), str(num_id))
    numPr.append(ni)
    pPr.append(numPr)


def remove_style_outline_lvl(style) -> None:
    pPr = style.element.get_or_add_pPr()
    ol = pPr.find(qn("w:outlineLvl"))
    if ol is not None:
        pPr.remove(ol)


def configure_template_styles_and_numbering(doc: Document) -> None:
    """Resmi şablonun stil ve çok düzeyli başlık numaralama tanımlarını düzenler."""
    # abstractNumId=0 -> Heading1/2/3 eşlemesi ve girintileri
    num_root = doc.part.numbering_part.element
    level_indents = {
        "0": ("567", "567"),
        "1": ("680", "680"),
        "2": ("850", "850"),
    }
    level_styles = {
        "0": doc.styles["Heading 1"].style_id,
        "1": doc.styles["Heading 2"].style_id,
        "2": doc.styles["Heading 3"].style_id,
    }
    for ab in num_root.findall(qn("w:abstractNum")):
        if ab.get(qn("w:abstractNumId")) == "0":
            for lvl in ab.findall(qn("w:lvl")):
                il = lvl.get(qn("w:ilvl"))
                if il in level_styles:
                    old_ps = lvl.find(qn("w:pStyle"))
                    if old_ps is not None:
                        lvl.remove(old_ps)
                    ps = OxmlElement("w:pStyle")
                    ps.set(qn("w:val"), level_styles[il])
                    lvl.insert(0, ps)

                    pPr = lvl.find(qn("w:pPr"))
                    if pPr is None:
                        pPr = OxmlElement("w:pPr")
                        lvl.append(pPr)
                    ind = pPr.find(qn("w:ind"))
                    if ind is None:
                        ind = OxmlElement("w:ind")
                        pPr.append(ind)
                    ind.set(qn("w:left"), level_indents[il][0])
                    ind.set(qn("w:hanging"), level_indents[il][1])

                    rPr = lvl.find(qn("w:rPr"))
                    if rPr is None:
                        rPr = OxmlElement("w:rPr")
                        lvl.append(rPr)
                    rf = rPr.find(qn("w:rFonts"))
                    if rf is None:
                        rf = OxmlElement("w:rFonts")
                        rPr.insert(0, rf)
                    rf.set(qn("w:ascii"), "Times New Roman")
                    rf.set(qn("w:hAnsi"), "Times New Roman")
                    rf.set(qn("w:cs"), "Times New Roman")

    # Heading 1..3 stilleri
    h1 = doc.styles["Heading 1"]
    clean_style_fonts_and_color(h1, "Times New Roman", 16.0, True, False, "000000", small_caps=False)
    h1pf = h1.paragraph_format
    h1pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h1pf.line_spacing = 1.0
    h1pf.space_before = Pt(0)
    h1pf.space_after = Pt(24)
    h1pf.keep_with_next = True
    h1pf.keep_together = True
    set_style_num_pr(h1, num_id=1, ilvl=0)

    h2 = doc.styles["Heading 2"]
    clean_style_fonts_and_color(h2, "Times New Roman", 12.0, True, False, "000000", small_caps=False)
    h2pf = h2.paragraph_format
    h2pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h2pf.line_spacing = 1.0
    h2pf.space_before = Pt(18)
    h2pf.space_after = Pt(10)
    h2pf.keep_with_next = True
    h2pf.keep_together = True
    set_style_num_pr(h2, num_id=1, ilvl=1)

    h3 = doc.styles["Heading 3"]
    clean_style_fonts_and_color(h3, "Times New Roman", 11.0, True, False, "000000", small_caps=False)
    h3pf = h3.paragraph_format
    h3pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h3pf.line_spacing = 1.0
    h3pf.space_before = Pt(14)
    h3pf.space_after = Pt(6)
    h3pf.keep_with_next = True
    h3pf.keep_together = True
    set_style_num_pr(h3, num_id=1, ilvl=2)

    # Normal ve ön/son bölüm stilleri
    clean_style_fonts_and_color(doc.styles["Normal"], "Times New Roman", 11.0, color_hex="000000")
    clean_style_fonts_and_color(doc.styles["Önsöz Metin"], "Times New Roman", 10.0, False, False, "000000")
    clean_style_fonts_and_color(doc.styles["Özet Metni"], "Times New Roman", 10.0, False, False, "000000")

    ilkbol = doc.styles["İLKBOL_BAŞLIKLAR"]
    ilkbol.base_style = doc.styles["Normal"]
    clean_style_fonts_and_color(ilkbol, "Times New Roman", 16.0, True, False, "000000", small_caps=False)
    ilkbol.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    ilkbol.paragraph_format.first_line_indent = Cm(0)
    ilkbol.paragraph_format.line_spacing = 1.0
    ilkbol.paragraph_format.space_before = Pt(0)
    ilkbol.paragraph_format.space_after = Pt(12)
    remove_style_outline_lvl(ilkbol)
    set_style_num_pr(ilkbol, num_id=0)

    clean_style_fonts_and_color(doc.styles["İLKSAYFALAR_ORTALI_BAŞLIKLARI"], "Times New Roman", 16.0, True, False, "000000", small_caps=False)

    sonbol = doc.styles["SONBOLUM_BAŞLIKLARI"]
    clean_style_fonts_and_color(sonbol, "Times New Roman", 16.0, True, False, "000000", small_caps=False)
    remove_style_outline_lvl(sonbol)
    set_style_num_pr(sonbol, num_id=0)

    clean_style_fonts_and_color(doc.styles["EK_BAŞLIĞI"], "Times New Roman", 14.0, True, False, "000000", small_caps=False)
    clean_style_fonts_and_color(doc.styles["1SatırŞekilYazısı"], "Times New Roman", 10.0, False, False, "000000")
    clean_style_fonts_and_color(doc.styles["2SatırŞekilYazısı"], "Times New Roman", 10.0, False, False, "000000")
    clean_style_fonts_and_color(doc.styles["1SatırTabloYazısı"], "Times New Roman", 10.0, False, False, "000000")
    clean_style_fonts_and_color(doc.styles["table of figures"], "Times New Roman", 10.0, False, False, "000000")

    clean_style_fonts_and_color(doc.styles["toc 1"], "Times New Roman", 12.0, True, False, "000000", small_caps=False)
    clean_style_fonts_and_color(doc.styles["toc 2"], "Times New Roman", 10.0, False, False, "000000", small_caps=False)
    clean_style_fonts_and_color(doc.styles["toc 3"], "Times New Roman", 10.0, False, False, "000000", small_caps=False)
    toc4 = doc.styles["toc 4"]
    toc4.base_style = None
    clean_style_fonts_and_color(toc4, "Times New Roman", 11.0, True, False, "000000", small_caps=False)
    toc4.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    toc4.paragraph_format.line_spacing = 1.25
    toc4.paragraph_format.left_indent = Cm(0)
    toc4.paragraph_format.first_line_indent = Cm(0)
    pPr4 = toc4.element.get_or_add_pPr()
    old_tabs = pPr4.find(qn("w:tabs"))
    if old_tabs is not None:
        pPr4.remove(old_tabs)
    tabs4 = OxmlElement("w:tabs")
    t_clr = OxmlElement("w:tab")
    t_clr.set(qn("w:val"), "clear")
    t_clr.set(qn("w:pos"), "567")
    t_rt = OxmlElement("w:tab")
    t_rt.set(qn("w:val"), "right")
    t_rt.set(qn("w:leader"), "dot")
    t_rt.set(qn("w:pos"), "8635")
    tabs4.append(t_clr)
    tabs4.append(t_rt)
    pPr4.append(tabs4)


def enable_update_fields_on_open(doc: Document) -> None:
    settings = doc.settings.element
    has_uf = False
    has_ncp = False
    for child in settings:
        if child.tag == qn("w:updateFields"):
            child.set(qn("w:val"), "true")
            has_uf = True
        elif child.tag == qn("w:doNotCompressPictures"):
            has_ncp = True
    if not has_uf:
        uf = OxmlElement("w:updateFields")
        uf.set(qn("w:val"), "true")
        settings.append(uf)
    if not has_ncp:
        settings.append(OxmlElement("w:doNotCompressPictures"))


def add_field(
    paragraph,
    field_text: str,
    font_size: Optional[float] = 11.0,
    bold: Optional[bool] = None,
    placeholder: str = " ",
) -> None:
    def _mk_run(txt: Optional[str] = None):
        r = paragraph.add_run(txt) if txt is not None else paragraph.add_run()
        set_run_font(r, "Times New Roman", font_size, bold=bold, color_rgb=RGBColor(0, 0, 0))
        return r

    rb = _mk_run()
    fb = OxmlElement("w:fldChar")
    fb.set(qn("w:fldCharType"), "begin")
    rb._r.append(fb)

    ri = _mk_run()
    ins = OxmlElement("w:instrText")
    ins.set(qn("xml:space"), "preserve")
    ins.text = f" {field_text} "
    ri._r.append(ins)

    rs = _mk_run()
    fs = OxmlElement("w:fldChar")
    fs.set(qn("w:fldCharType"), "separate")
    rs._r.append(fs)

    _mk_run(placeholder)

    re_ = _mk_run()
    fe = OxmlElement("w:fldChar")
    fe.set(qn("w:fldCharType"), "end")
    re_._r.append(fe)


def replace_cell_para(
    cell,
    para_idx: int,
    lines: List[str],
    font_size: Optional[float] = None,
    bold: Optional[bool] = None,
) -> None:
    """Hücredeki mevcut paragrafın pPr stilini koruyarak metnini değiştirir (kilitli SDT'leri temizler)."""
    p = cell.paragraphs[para_idx]
    p_el = p._p
    for ch in list(p_el):
        if ch.tag != qn("w:pPr"):
            p_el.remove(ch)
    for idx, ln in enumerate(lines):
        if idx > 0:
            r_br = p.add_run()
            r_br.add_break()
        r = p.add_run(ln)
        if font_size is not None or bold is not None:
            set_run_font(r, "Times New Roman", font_size, bold=bold, color_rgb=RGBColor(0, 0, 0))


def populate_cover_and_approval(doc: Document) -> None:
    """Resmi şablonun pencere kapak (Table 0) ve onay sayfası (Table 1) tablolarını doldurur."""
    tbl_cover = doc.tables[0]
    replace_cell_para(tbl_cover.cell(0, 0), 0, [THESIS_TITLE_TR])
    replace_cell_para(tbl_cover.cell(1, 0), 0, [AUTHOR_NAME, STUDENT_ID], font_size=12.0, bold=True)
    replace_cell_para(tbl_cover.cell(2, 0), 0, [DELIVERY_MONTH_YEAR])

    tbl_app = doc.tables[1]
    replace_cell_para(tbl_app.cell(0, 1), 0, [THESIS_TITLE_TR])
    replace_cell_para(tbl_app.cell(1, 1), 0, [f"{AUTHOR_NAME} ({STUDENT_ID})"])
    for extra_i in range(1, len(tbl_app.cell(1, 1).paragraphs)):
        replace_cell_para(tbl_app.cell(1, 1), extra_i, [""])
    replace_cell_para(tbl_app.cell(2, 1), 0, [ADVISOR_NAME])
    replace_cell_para(tbl_app.cell(3, 1), 0, [DELIVERY_DATE_PLACEHOLDER])


def reset_template_body_keeping_front_sections(doc: Document):
    """Kapak (Sec 0) ve Onay (Sec 1) dışındaki tüm şablon örnek içeriklerini siler; Front Matter sectPr'sini döndürür."""
    body = doc.element.body
    children = list(body)
    p_sect_indices = [
        i for i, ch in enumerate(children)
        if ch.tag == qn("w:p") and ch.find("./w:pPr/w:sectPr", { "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main" }) is not None
    ]
    if len(p_sect_indices) < 3:
        raise RuntimeError(f"Beklenen 3 bölüm sonu bulunamadı: {p_sect_indices}")

    approval_end_idx = p_sect_indices[1]
    front_end_idx = p_sect_indices[2]
    sect_pr_front = copy.deepcopy(children[front_end_idx].find(qn("w:pPr") + "/" + qn("w:sectPr")))
    pg_num = sect_pr_front.find(qn("w:pgNumType"))
    if pg_num is not None and qn("w:start") in pg_num.attrib:
        del pg_num.attrib[qn("w:start")]

    # approval_end_idx'ten sonraki her şeyi (son <w:sectPr> hariç) kaldır
    for ch in children[approval_end_idx + 1:-1]:
        body.remove(ch)

    return sect_pr_front


def add_inline_formatted_runs(
    p,
    text: str,
    base_size: float = 11.0,
    base_bold: bool = False,
    base_italic: bool = False,
    color_rgb: Optional[RGBColor] = None,
) -> None:
    token_re = re.compile(r"(`[^`]+`|\*\*(?:[^*]|\*(?!\*))+?\*\*|\*[^*]+?\*)")
    pos = 0
    for m in token_re.finditer(text):
        if m.start() > pos:
            r = p.add_run(text[pos:m.start()])
            set_run_font(r, "Times New Roman", base_size, base_bold, base_italic, color_rgb)
        tok = m.group(0)
        if tok.startswith("`") and tok.endswith("`"):
            r = p.add_run(tok[1:-1])
            set_run_font(r, "Consolas", max(base_size - 1.5, 8.5), base_bold, base_italic, color_rgb)
        elif tok.startswith("**") and tok.endswith("**"):
            add_inline_formatted_runs(p, tok[2:-2], base_size, True, base_italic, color_rgb)
        elif tok.startswith("*") and tok.endswith("*"):
            add_inline_formatted_runs(p, tok[1:-1], base_size, base_bold, True, color_rgb)
        pos = m.end()
    if pos < len(text):
        r = p.add_run(text[pos:])
        set_run_font(r, "Times New Roman", base_size, base_bold, base_italic, color_rgb)


def add_page_break_para(doc: Document) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.0
    p.add_run().add_break(WD_BREAK.PAGE)


def add_sayfa_label(doc: Document) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p.paragraph_format.first_line_indent = Cm(0)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run("Sayfa")
    set_run_font(r, "Times New Roman", 10.0, bold=False, color_rgb=RGBColor(0, 0, 0))


def split_front_matter(md_text: str) -> dict:
    sections = {}
    current = None
    buf: List[str] = []
    for ln in md_text.splitlines():
        if ln.startswith("# "):
            if current is not None:
                sections[current] = "\n".join(buf)
            current = ln[2:].strip().upper()
            buf = [ln]
        else:
            buf.append(ln)
    if current is not None:
        sections[current] = "\n".join(buf)
    return sections


def extract_prose_paragraphs(section_md: str) -> List[str]:
    paras: List[str] = []
    buf: List[str] = []
    for ln in section_md.splitlines():
        st = ln.strip()
        if st.startswith("# "):
            continue
        if not st:
            if buf:
                paras.append(" ".join(buf))
                buf = []
        else:
            buf.append(st)
    if buf:
        paras.append(" ".join(buf))
    return paras


def add_symbol_key_runs(p, key: str, size_pt: float = 10.0) -> None:
    if key == "S_val":
        r1 = p.add_run("S")
        set_run_font(r1, "Times New Roman", size_pt, bold=False, color_rgb=RGBColor(0, 0, 0))
        r2 = p.add_run("val")
        set_run_font(r2, "Times New Roman", size_pt, bold=False, color_rgb=RGBColor(0, 0, 0))
        r2.font.subscript = True
    elif key == "w_c":
        r1 = p.add_run("w")
        set_run_font(r1, "Times New Roman", size_pt, bold=False, color_rgb=RGBColor(0, 0, 0))
        r2 = p.add_run("c")
        set_run_font(r2, "Times New Roman", size_pt, bold=False, color_rgb=RGBColor(0, 0, 0))
        r2.font.subscript = True
    else:
        rk = p.add_run(key)
        set_run_font(rk, "Times New Roman", size_pt, bold=False, color_rgb=RGBColor(0, 0, 0))


def add_symbol_or_abbr_line(doc: Document, key: str, desc: str) -> None:
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.left_indent = Cm(2.8)
    pf.first_line_indent = Cm(-2.8)
    pf.line_spacing = 1.25
    pf.space_before = Pt(0)
    pf.space_after = Pt(2)
    pf.alignment = WD_ALIGN_PARAGRAPH.LEFT

    pPr = p._p.get_or_add_pPr()
    old_tabs = pPr.find(qn("w:tabs"))
    if old_tabs is not None:
        pPr.remove(old_tabs)
    tabs = OxmlElement("w:tabs")
    t_clr = OxmlElement("w:tab")
    t_clr.set(qn("w:val"), "clear")
    t_clr.set(qn("w:pos"), "567")
    t_left = OxmlElement("w:tab")
    t_left.set(qn("w:val"), "left")
    t_left.set(qn("w:pos"), "1588")
    tabs.append(t_clr)
    tabs.append(t_left)
    pPr.append(tabs)

    add_symbol_key_runs(p, key, size_pt=10.0)
    rc = p.add_run("\t: ")
    set_run_font(rc, "Times New Roman", 10.0, bold=False, color_rgb=RGBColor(0, 0, 0))
    add_inline_formatted_runs(p, desc, base_size=10.0, color_rgb=RGBColor(0, 0, 0))


def build_front_matter(doc: Document, front_parts: dict, sect_pr_front) -> None:
    # 1. BEYAN SAYFASI
    p_b_title = doc.add_paragraph("Beyan", style="İLKSAYFALAR_ORTALI_BAŞLIKLARI")
    p_b_title.paragraph_format.space_after = Pt(24)

    p_b_body = doc.add_paragraph(style="Önsöz Metin")
    p_b_body.paragraph_format.line_spacing = 1.5
    r_b = p_b_body.add_run(
        "Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği Bölümü bitirme projesi "
        "yazım kurallarına uygun olarak hazırladığım “"
        f"{THESIS_TITLE_TR}” başlıklı proje dokümanımın içindeki bütün bilgilerin doğru olduğunu, "
        "bilgilerin üretilmesi ve sunulmasında bilimsel etik kurallarına uygun davrandığımı, "
        "kullandığım bütün kaynakları atıf yaparak belirttiğimi, maddi ve manevi desteği olan "
        "tüm kurum/kuruluş ve kişileri belirttiğimi, burada sunduğum veri ve bilgileri unvan "
        "almak amacıyla daha önce hiçbir şekilde kullanmadığımı beyan ederim."
    )
    set_run_font(r_b, "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))

    p_b_date = doc.add_paragraph(style="EBeyanTarih")
    p_b_date.paragraph_format.space_before = Pt(24)
    set_run_font(p_b_date.add_run(DELIVERY_DATE_PLACEHOLDER), "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))

    doc.add_paragraph("", style="BOŞLUK")
    p_b_auth = doc.add_paragraph(style="TYazarıSağda")
    set_run_font(p_b_auth.add_run(AUTHOR_NAME), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))

    add_page_break_para(doc)

    # 2. ÖNSÖZ SAYFASI
    doc.add_paragraph("Önsöz", style="İLKBOL_BAŞLIKLAR")
    doc.add_paragraph("", style="BOŞLUK")
    for para_txt in extract_prose_paragraphs(front_parts["ÖNSÖZ"]):
        if para_txt.startswith(AUTHOR_NAME) or "Elazığ, 2026" in para_txt:
            continue
        p_o = doc.add_paragraph(style="Önsöz Metin")
        add_inline_formatted_runs(p_o, para_txt, base_size=10.0, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    p_o_auth = doc.add_paragraph(style="TYazarıSağda")
    set_run_font(p_o_auth.add_run(AUTHOR_NAME), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    p_o_loc = doc.add_paragraph()
    p_o_loc.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p_o_loc.paragraph_format.first_line_indent = Cm(0)
    p_o_loc.paragraph_format.line_spacing = 1.0
    set_run_font(p_o_loc.add_run("Elazığ, 2026"), "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))

    add_page_break_para(doc)

    # 3. İÇİNDEKİLER SAYFASI
    p_toc_t = doc.add_paragraph("İçindekiler", style="İLKBOL_BAŞLIKLAR")
    p_toc_t.paragraph_format.space_after = Pt(12)
    add_sayfa_label(doc)
    p_toc = doc.add_paragraph()
    p_toc.paragraph_format.first_line_indent = Cm(0)
    p_toc.paragraph_format.line_spacing = 1.25
    add_field(
        p_toc,
        r'TOC \o "1-3" \h \z \t "İLKBOL_BAŞLIKLAR;4;SONBOLUM_BAŞLIKLARI;4"',
        font_size=10.5,
        placeholder="[İçindekiler listesini oluşturmak için Ctrl+A ardından F9 tuşuna basınız]",
    )
    add_page_break_para(doc)

    # 4. ÖZET SAYFASI
    doc.add_paragraph("Özet", style="İLKBOL_BAŞLIKLAR")
    p_oz_title = doc.add_paragraph(style="Küçük Tez Başlığı")
    set_run_font(p_oz_title.add_run(THESIS_TITLE_TR), "Times New Roman", 14.0, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    p_oz_auth = doc.add_paragraph(style="TYazarı")
    set_run_font(p_oz_auth.add_run(AUTHOR_NAME), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    for line in ("Fırat Üniversitesi", "Teknoloji Fakültesi", "Yazılım Mühendisliği Bölümü"):
        p_inst = doc.add_paragraph()
        p_inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_inst.paragraph_format.first_line_indent = Cm(0)
        p_inst.paragraph_format.line_spacing = 1.0
        p_inst.paragraph_format.space_before = Pt(0)
        p_inst.paragraph_format.space_after = Pt(2)
        set_run_font(p_inst.add_run(line), "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    for para_txt in extract_prose_paragraphs(front_parts["ÖZET"]):
        p_z = doc.add_paragraph(style="Özet Metni")
        if para_txt.startswith("**Anahtar Kelimeler:**"):
            p_z.paragraph_format.first_line_indent = Cm(0)
            p_z.paragraph_format.space_before = Pt(8)
        add_inline_formatted_runs(p_z, para_txt, base_size=10.0, color_rgb=RGBColor(0, 0, 0))
    add_page_break_para(doc)

    # 5. ABSTRACT SAYFASI
    doc.add_paragraph("Abstract", style="İLKBOL_BAŞLIKLAR")
    p_ab_title = doc.add_paragraph(style="Küçük Tez Başlığı")
    set_run_font(p_ab_title.add_run(THESIS_TITLE_EN), "Times New Roman", 14.0, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    p_ab_auth = doc.add_paragraph(style="TYazarı")
    set_run_font(p_ab_auth.add_run(AUTHOR_NAME), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    for line in ("Fırat University", "Faculty of Technology", "Department of Software Engineering"):
        p_inst = doc.add_paragraph()
        p_inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_inst.paragraph_format.first_line_indent = Cm(0)
        p_inst.paragraph_format.line_spacing = 1.0
        p_inst.paragraph_format.space_before = Pt(0)
        p_inst.paragraph_format.space_after = Pt(2)
        set_run_font(p_inst.add_run(line), "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))
    doc.add_paragraph("", style="BOŞLUK")
    for para_txt in extract_prose_paragraphs(front_parts["ABSTRACT"]):
        p_z = doc.add_paragraph(style="Özet Metni")
        if para_txt.startswith("**Keywords:**"):
            p_z.paragraph_format.first_line_indent = Cm(0)
            p_z.paragraph_format.space_before = Pt(8)
        add_inline_formatted_runs(p_z, para_txt, base_size=10.0, color_rgb=RGBColor(0, 0, 0))
    add_page_break_para(doc)

    # 6. ŞEKİLLER LİSTESİ, 7. TABLOLAR LİSTESİ, 8. EKLER LİSTESİ
    for lst_title, lst_instr, ph in [
        ("Şekiller Listesi", r'TOC \h \z \c "Şekil"', "[Şekiller listesini oluşturmak için Ctrl+A ardından F9 tuşuna basınız]"),
        ("Tablolar Listesi", r'TOC \h \z \c "Tablo"', "[Tablolar listesini oluşturmak için Ctrl+A ardından F9 tuşuna basınız]"),
        ("Ekler Listesi", r'TOC \h \z \c "Ek-"', "[Ekler listesini oluşturmak için Ctrl+A ardından F9 tuşuna basınız]"),
    ]:
        doc.add_paragraph(lst_title, style="İLKBOL_BAŞLIKLAR")
        add_sayfa_label(doc)
        p_l = doc.add_paragraph(style="table of figures")
        add_field(p_l, lst_instr, font_size=10.0, placeholder=ph)
        add_page_break_para(doc)

    # 9. SİMGELER VE KISALTMALAR
    doc.add_paragraph("Simgeler ve Kısaltmalar", style="İLKBOL_BAŞLIKLAR")
    p_sh = doc.add_paragraph()
    p_sh.paragraph_format.first_line_indent = Cm(0)
    p_sh.paragraph_format.space_before = Pt(6)
    p_sh.paragraph_format.space_after = Pt(4)
    p_sh.paragraph_format.line_spacing = 1.0
    set_run_font(p_sh.add_run("Simgeler"), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    for sym, desc in SYMBOLS_LIST:
        add_symbol_or_abbr_line(doc, sym, desc)

    doc.add_paragraph("", style="BOŞLUK")
    p_kh = doc.add_paragraph()
    p_kh.paragraph_format.first_line_indent = Cm(0)
    p_kh.paragraph_format.space_before = Pt(6)
    p_kh.paragraph_format.space_after = Pt(4)
    p_kh.paragraph_format.line_spacing = 1.0
    set_run_font(p_kh.add_run("Kısaltmalar"), "Times New Roman", 11.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    for ln in front_parts["KISALTMALAR LİSTESİ"].splitlines():
        st = ln.strip()
        m = re.match(r"^[-*]\s+\*\*([^*]+):\*\*\s*(.+)$", st)
        if m:
            add_symbol_or_abbr_line(doc, m.group(1).strip(), m.group(2).strip())

    # Front Matter Section sonu (Romen rakamını kapatıp Bölüm 1'i Arap rakamı 1 ile başlatır)
    p_sec_end = doc.add_paragraph()
    p_sec_end.paragraph_format.first_line_indent = Cm(0)
    p_sec_end.paragraph_format.space_before = Pt(0)
    p_sec_end.paragraph_format.space_after = Pt(0)
    p_sec_end.paragraph_format.line_spacing = 1.0
    pPr = p_sec_end._p.get_or_add_pPr()
    pPr.append(sect_pr_front)


def set_cell_shading(cell, fill_hex: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tcPr.append(shd)


def set_cell_margins(cell, top_dxa: int = 60, bottom_dxa: int = 60, left_dxa: int = 90, right_dxa: int = 90) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    old = tcPr.find(qn("w:tcMar"))
    if old is not None:
        tcPr.remove(old)
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top_dxa), ("bottom", bottom_dxa), ("left", left_dxa), ("right", right_dxa)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        tcMar.append(el)
    tcPr.append(tcMar)


def set_row_cant_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def set_row_header(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))


def set_paragraph_shading(p, fill_hex: str) -> None:
    pPr = p._p.get_or_add_pPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    pPr.append(shd)


def parse_table_block(lines: List[str]) -> Tuple[List[str], List[str], List[List[str]]]:
    def split_row(line: str) -> List[str]:
        s = line.strip()
        if s.startswith("|"):
            s = s[1:]
        if s.endswith("|"):
            s = s[:-1]
        return [c.strip() for c in s.split("|")]

    headers = split_row(lines[0])
    sep_cells = split_row(lines[1])
    aligns: List[str] = []
    for c in sep_cells:
        if c.startswith(":") and c.endswith(":"):
            aligns.append("center")
        elif c.endswith(":"):
            aligns.append("right")
        else:
            aligns.append("left")
    while len(aligns) < len(headers):
        aligns.append("left")

    rows: List[List[str]] = []
    for ln in lines[2:]:
        cells = split_row(ln)
        while len(cells) < len(headers):
            cells.append("")
        rows.append(cells[:len(headers)])
    return headers, aligns, rows


def add_markdown_table(doc: Document, lines: List[str]) -> None:
    headers, aligns, rows = parse_table_block(lines)
    ncols = len(headers)
    if ncols >= 10:
        hdr_size, body_size, pad_lr = 7.5, 7.5, 45
    elif ncols >= 7:
        hdr_size, body_size, pad_lr = 8.5, 8.5, 60
    else:
        hdr_size, body_size, pad_lr = 9.5, 9.5, 90

    tbl = doc.add_table(rows=1 + len(rows), cols=ncols)
    tbl.style = "Düz Tablo 21"
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = True

    hdr_row = tbl.rows[0]
    set_row_cant_split(hdr_row)
    set_row_header(hdr_row)
    for j, h_text in enumerate(headers):
        cell = hdr_row.cells[j]
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        set_cell_shading(cell, "E2E8F0")
        set_cell_margins(cell, 70, 70, pad_lr, pad_lr)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.first_line_indent = Cm(0)
        p.paragraph_format.line_spacing = 1.1
        p.paragraph_format.space_before = Pt(1)
        p.paragraph_format.space_after = Pt(1)
        add_inline_formatted_runs(p, h_text, base_size=hdr_size, base_bold=True, color_rgb=RGBColor(0, 0, 0))

    for i, r_data in enumerate(rows):
        row = tbl.rows[i + 1]
        set_row_cant_split(row)
        for j, val in enumerate(r_data):
            cell = row.cells[j]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            set_cell_margins(cell, 55, 55, pad_lr, pad_lr)
            if i % 2 == 1:
                set_cell_shading(cell, "F8FAFC")
            p = cell.paragraphs[0]
            al = aligns[j]
            if al == "right":
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            elif al == "center":
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.first_line_indent = Cm(0)
            p.paragraph_format.line_spacing = 1.1
            p.paragraph_format.space_before = Pt(1)
            p.paragraph_format.space_after = Pt(1)
            add_inline_formatted_runs(p, val, base_size=body_size, base_bold=False, color_rgb=RGBColor(0, 0, 0))

    sp = doc.add_paragraph()
    sp.paragraph_format.first_line_indent = Cm(0)
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)
    sp.paragraph_format.line_spacing = 1.0


def add_figure_caption(doc: Document, chap_num: int, fig_idx: int, title_text: str) -> None:
    st_name = "1SatırŞekilYazısı" if len(title_text) <= 72 else "2SatırŞekilYazısı"
    p_cap = doc.add_paragraph(style=st_name)
    if st_name == "1SatırŞekilYazısı":
        p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    else:
        p_cap.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p_cap.paragraph_format.tab_stops.clear_all()
    p_cap.paragraph_format.tab_stops.add_tab_stop(Cm(1.75), WD_TAB_ALIGNMENT.LEFT)

    r1 = p_cap.add_run("Şekil ")
    set_run_font(r1, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    add_field(p_cap, r"STYLEREF 1 \s", font_size=10.0, bold=True, placeholder=str(chap_num))
    r2 = p_cap.add_run(".")
    set_run_font(r2, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    add_field(p_cap, r"SEQ Şekil \* ARABIC \s 1", font_size=10.0, bold=True, placeholder=str(fig_idx))
    r3 = p_cap.add_run(".\t")
    set_run_font(r3, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))

    add_inline_formatted_runs(p_cap, title_text, base_size=10.0, base_bold=False, color_rgb=RGBColor(0, 0, 0))


def add_table_caption(doc: Document, chap_num: int, tbl_idx: int, title_text: str, is_appendix: bool = False) -> None:
    p_tc = doc.add_paragraph(style="1SatırTabloYazısı")
    p_tc.paragraph_format.keep_with_next = True
    p_tc.alignment = WD_ALIGN_PARAGRAPH.CENTER if len(title_text) <= 72 else WD_ALIGN_PARAGRAPH.JUSTIFY
    p_tc.paragraph_format.tab_stops.clear_all()
    p_tc.paragraph_format.tab_stops.add_tab_stop(Cm(1.70), WD_TAB_ALIGNMENT.LEFT)

    if is_appendix:
        r1 = p_tc.add_run("Tablo E3.")
        set_run_font(r1, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
        add_field(p_tc, r"SEQ Tablo_E3. \* ARABIC", font_size=10.0, bold=True, placeholder=str(tbl_idx))
        r3 = p_tc.add_run(".\t")
        set_run_font(r3, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
    else:
        r1 = p_tc.add_run("Tablo ")
        set_run_font(r1, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
        add_field(p_tc, r"STYLEREF 1 \s", font_size=10.0, bold=True, placeholder=str(chap_num))
        r2 = p_tc.add_run(".")
        set_run_font(r2, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))
        add_field(p_tc, r"SEQ Tablo \* ARABIC \s 1", font_size=10.0, bold=True, placeholder=str(tbl_idx))
        r3 = p_tc.add_run(".\t")
        set_run_font(r3, "Times New Roman", 10.0, bold=True, color_rgb=RGBColor(0, 0, 0))

    add_inline_formatted_runs(p_tc, title_text, base_size=10.0, base_bold=False, color_rgb=RGBColor(0, 0, 0))


def render_body_file(doc: Document, md_text: str, base_dir: Path, is_first_chapter: bool = False) -> None:
    lines = md_text.splitlines()
    i = 0
    n = len(lines)
    current_chap_num = 1
    fig_counter = 0
    tbl_counter = 0
    eq_counter = 0
    is_special_section = False  # Kaynaklar veya Ekler
    is_appendix_section = False
    last_ended_with_page_break = False

    while i < n:
        stripped = lines[i].strip()
        if not stripped:
            i += 1
            continue

        # Kod bloğu
        if stripped.startswith("```"):
            last_ended_with_page_break = False
            i += 1
            code_lines = []
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.first_line_indent = Cm(0)
            pf.left_indent = Cm(0.5)
            pf.right_indent = Cm(0.5)
            pf.line_spacing = 1.1
            pf.space_before = Pt(4)
            pf.space_after = Pt(6)
            pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
            set_paragraph_shading(p, "F1F5F9")
            r = p.add_run("\n".join(code_lines))
            set_run_font(r, "Consolas", 8.5, False, False, RGBColor(15, 23, 42))
            continue

        # Denklem bloğu $$ ... $$
        if stripped.startswith("$$") and stripped.endswith("$$") and len(stripped) > 4:
            eq_counter += 1
            formula = stripped[2:-2].strip()
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            pf = p.paragraph_format
            pf.first_line_indent = Cm(0)
            pf.line_spacing = 1.15
            pf.space_before = Pt(8)
            pf.space_after = Pt(8)
            pf.tab_stops.clear_all()
            pf.tab_stops.add_tab_stop(Cm(7.62), WD_TAB_ALIGNMENT.CENTER)
            pf.tab_stops.add_tab_stop(Cm(15.25), WD_TAB_ALIGNMENT.RIGHT)

            r_f = p.add_run(f"\t{formula}")
            set_run_font(r_f, "Times New Roman", 11.0, False, True, RGBColor(0, 0, 0))
            r_num = p.add_run(f"\t({current_chap_num}.{eq_counter})")
            set_run_font(r_num, "Times New Roman", 11.0, False, False, RGBColor(0, 0, 0))
            i += 1
            continue

        # Seviye 1 Başlık (# ...)
        if stripped.startswith("# "):
            raw_title = stripped[2:].strip()
            upper_t = raw_title.upper()
            if upper_t in {"KAYNAKLAR", "EKLER"}:
                is_special_section = True
                is_appendix_section = (upper_t == "EKLER")
                add_page_break_para(doc)
                clean_title = "Kaynaklar" if upper_t == "KAYNAKLAR" else "Ekler"
                p_sb = doc.add_paragraph(clean_title, style="SONBOLUM_BAŞLIKLARI")
                p_sb.alignment = WD_ALIGN_PARAGRAPH.LEFT
            else:
                is_special_section = False
                is_appendix_section = False
                m_ch = re.match(r"^(\d+)\.\s*(.+)$", raw_title)
                if m_ch:
                    current_chap_num = int(m_ch.group(1))
                    title_only = to_turkish_title_case(m_ch.group(2))
                else:
                    title_only = to_turkish_title_case(raw_title)
                fig_counter = 0
                tbl_counter = 0
                eq_counter = 0
                if not is_first_chapter and not last_ended_with_page_break:
                    add_page_break_para(doc)
                doc.add_paragraph(title_only, style="Heading 1")
                last_ended_with_page_break = False
            i += 1
            continue

        # Seviye 2 Başlık (## ...)
        if stripped.startswith("## "):
            raw_h2 = stripped[3:].strip()
            m_ek = re.match(r"^Ek-\s*(\d+)\s*:\s*(.+)$", raw_h2)
            if m_ek and is_appendix_section:
                ek_num = int(m_ek.group(1))
                ek_title = m_ek.group(2).strip()
                if ek_num >= 2:
                    add_page_break_para(doc)
                p_ek = doc.add_paragraph(style="EK_BAŞLIĞI")
                p_ek.paragraph_format.tab_stops.clear_all()
                p_ek.paragraph_format.tab_stops.add_tab_stop(Cm(1.80), WD_TAB_ALIGNMENT.LEFT)
                set_run_font(p_ek.add_run("Ek- "), "Times New Roman", 14.0, True, False, RGBColor(0, 0, 0))
                add_field(p_ek, r"SEQ Ek- \* ARABIC", font_size=14.0, bold=True, placeholder=str(ek_num))
                set_run_font(p_ek.add_run(f":\t{ek_title}"), "Times New Roman", 14.0, True, False, RGBColor(0, 0, 0))
            else:
                clean_h2 = re.sub(r"^\d+\.\d+\.?\s*", "", raw_h2).replace("`", "")
                doc.add_paragraph(clean_h2, style="Heading 2")
            i += 1
            continue

        # Seviye 3 Başlık (### ...)
        if stripped.startswith("### "):
            raw_h3 = stripped[4:].strip()
            clean_h3 = re.sub(r"^\d+\.\d+\.\d+\.?\s*", "", raw_h3).replace("`", "")
            if is_special_section:
                p_sub = doc.add_paragraph()
                p_sub.paragraph_format.first_line_indent = Cm(0)
                p_sub.paragraph_format.space_before = Pt(10)
                p_sub.paragraph_format.space_after = Pt(4)
                p_sub.paragraph_format.keep_with_next = True
                set_run_font(p_sub.add_run(clean_h3), "Times New Roman", 11.0, True, False, RGBColor(0, 0, 0))
            else:
                doc.add_paragraph(clean_h3, style="Heading 3")
            i += 1
            continue

        # Görsel ![Şekil X.Y. Başlık](path)
        img_m = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)$", stripped)
        if img_m:
            raw_cap = img_m.group(1).strip()
            rel_path = img_m.group(2).strip()
            img_path = (base_dir / rel_path).resolve()
            cap_title = re.sub(r"^Şekil\s+\d+\.\d+\.\s*", "", raw_cap)
            fig_counter += 1

            if img_path.exists() and img_path.name in ROTATE_FULLPAGE_FIGURES:
                if not last_ended_with_page_break:
                    add_page_break_para(doc)
                with Image.open(img_path) as im:
                    rot = im.rotate(90, expand=True)
                    rw, rh = rot.size
                    bio = io.BytesIO()
                    rot.save(bio, format="PNG")
                    bio.seek(0)
                max_w_cm, max_h_cm = 14.5, 20.8
                scale = min(max_w_cm / rw, max_h_cm / rh)
                height_cm = rh * scale
                p_img = doc.add_paragraph(style="ŞekilNesnesi")
                p_img.paragraph_format.keep_with_next = True
                p_img.paragraph_format.space_before = Pt(0)
                p_img.paragraph_format.space_after = Pt(4)
                p_img.add_run().add_picture(bio, height=Cm(height_cm))
                add_figure_caption(doc, current_chap_num, fig_counter, cap_title)
                add_page_break_para(doc)
                last_ended_with_page_break = True
            else:
                last_ended_with_page_break = False
                p_sp = doc.add_paragraph("", style="BOŞLUK")
                p_sp.paragraph_format.keep_with_next = True

                if img_path.exists():
                    p_img = doc.add_paragraph(style="ŞekilNesnesi")
                    p_img.paragraph_format.keep_with_next = True
                    p_img.paragraph_format.space_before = Pt(4)
                    p_img.paragraph_format.space_after = Pt(2)
                    p_img.add_run().add_picture(str(img_path), width=Cm(14.5))
                    add_figure_caption(doc, current_chap_num, fig_counter, cap_title)
                else:
                    p_miss = doc.add_paragraph(f"[Eksik Şekil: {rel_path}]")
                    p_miss.alignment = WD_ALIGN_PARAGRAPH.CENTER
            i += 1
            continue

        # Tablo Başlığı satırı
        m_tbl_cap = re.match(r"^Tablo\s+([A-Z0-9]+\.[0-9]+)\.\s*(.+)$", stripped)
        if m_tbl_cap:
            tbl_title = m_tbl_cap.group(2).strip()
            tbl_counter += 1
            add_table_caption(doc, current_chap_num, tbl_counter, tbl_title, is_appendix=is_appendix_section)
            i += 1
            continue

        # Markdown Tablo bloğu
        if stripped.startswith("|") and i + 1 < n and re.match(r"^\|[\s:\-\|]+\|$", lines[i + 1].strip()):
            tbl_lines = [lines[i], lines[i + 1]]
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i])
                i += 1
            add_markdown_table(doc, tbl_lines)
            continue

        # Madde işareti listesi
        if re.match(r"^[-*]\s+", stripped):
            item_txt = re.sub(r"^[-*]\s+", "", stripped)
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.left_indent = Cm(1.0)
            pf.first_line_indent = Cm(-0.45)
            pf.line_spacing = 1.5
            pf.space_before = Pt(0)
            pf.space_after = Pt(2)
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.tab_stops.clear_all()
            pf.tab_stops.add_tab_stop(Cm(1.0), WD_TAB_ALIGNMENT.LEFT)
            set_run_font(p.add_run("•\t"), "Times New Roman", 11.0, color_rgb=RGBColor(0, 0, 0))
            add_inline_formatted_runs(p, item_txt, base_size=11.0, color_rgb=RGBColor(0, 0, 0))
            i += 1
            continue

        # Numaralı liste (ama kaynakça [1] değil)
        m_num_li = re.match(r"^(\d+)\.\s+(.+)$", stripped)
        if m_num_li:
            num_str, item_txt = m_num_li.group(1), m_num_li.group(2)
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.left_indent = Cm(1.0)
            pf.first_line_indent = Cm(-0.5)
            pf.line_spacing = 1.5
            pf.space_before = Pt(0)
            pf.space_after = Pt(2)
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.tab_stops.clear_all()
            pf.tab_stops.add_tab_stop(Cm(1.0), WD_TAB_ALIGNMENT.LEFT)
            set_run_font(p.add_run(f"{num_str}.\t"), "Times New Roman", 11.0, color_rgb=RGBColor(0, 0, 0))
            add_inline_formatted_runs(p, item_txt, base_size=11.0, color_rgb=RGBColor(0, 0, 0))
            i += 1
            continue

        # Normal paragraf veya Kaynakça satırı
        last_ended_with_page_break = False
        para_lines = [stripped]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith("#")
                or nxt.startswith("```")
                or nxt.startswith("$$")
                or nxt.startswith("|")
                or nxt.startswith("![")
                or re.match(r"^Tablo\s+[A-Z0-9]+\.[0-9]+\.", nxt)
                or re.match(r"^[-*]\s+", nxt)
                or re.match(r"^\d+\.\s+", nxt)
            ):
                break
            para_lines.append(nxt)
            i += 1

        full_text = " ".join(para_lines)
        m_bib = re.match(r"^(\[\d+\])\s+(.+)$", full_text)
        if m_bib:
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.left_indent = Cm(1.25)
            pf.first_line_indent = Cm(-1.25)
            pf.line_spacing = 1.25
            pf.space_before = Pt(0)
            pf.space_after = Pt(4)
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.tab_stops.clear_all()
            pf.tab_stops.add_tab_stop(Cm(1.25), WD_TAB_ALIGNMENT.LEFT)
            set_run_font(p.add_run(f"{m_bib.group(1)}\t"), "Times New Roman", 10.0, color_rgb=RGBColor(0, 0, 0))
            add_inline_formatted_runs(p, m_bib.group(2), base_size=10.0, color_rgb=RGBColor(0, 0, 0))
        else:
            p = doc.add_paragraph(style="Normal")
            add_inline_formatted_runs(p, full_text, base_size=11.0, color_rgb=RGBColor(0, 0, 0))


def build() -> None:
    if not TEMPLATE_DOCX.exists():
        raise FileNotFoundError(f"Resmi Word şablonu bulunamadı: {TEMPLATE_DOCX}")

    doc = Document(str(TEMPLATE_DOCX))
    enable_update_fields_on_open(doc)
    configure_template_styles_and_numbering(doc)
    populate_cover_and_approval(doc)
    sect_pr_front = reset_template_body_keeping_front_sections(doc)

    front_md = (BOLUM_DIR / "00_on_kisim.md").read_text(encoding="utf-8")
    front_parts = split_front_matter(front_md)
    build_front_matter(doc, front_parts, sect_pr_front)

    body_files = sorted(f for f in BOLUM_DIR.glob("*.md") if not f.name.startswith("00_"))
    for idx, bf in enumerate(body_files):
        txt = bf.read_text(encoding="utf-8")
        render_body_file(doc, txt, BOLUM_DIR, is_first_chapter=(idx == 0))

    # Romen rakamlı alt bilgilerdeki olası smallCaps biçimlerini temizle
    for sec in doc.sections:
        for ftr in (sec.footer, sec.first_page_footer):
            if ftr is not None:
                for sc in list(ftr._element.iter(qn("w:smallCaps"))):
                    parent = sc.getparent()
                    if parent is not None:
                        parent.remove(sc)

    try:
        doc.save(str(OUT_DOCX))
        if FALLBACK_DOCX.exists():
            FALLBACK_DOCX.unlink()
        print(f"Saved thesis to {OUT_DOCX}")
    except PermissionError:
        doc.save(str(FALLBACK_DOCX))
        print(f"PermissionError on {OUT_DOCX}; saved thesis to {FALLBACK_DOCX}")


if __name__ == "__main__":
    build()
