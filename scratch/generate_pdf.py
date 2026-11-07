import os
import re
import subprocess
import markdown
import fitz

def build_pdf():
    # 1. Read PROJE_OZETI_V2.md up to Section 11
    with open("PROJE_OZETI_V2.md", "r", encoding="utf-8") as f:
        full_text = f.read()

    lines = full_text.splitlines()
    sec11_idx = len(lines)
    for i, line in enumerate(lines):
        if line.strip().startswith("## 11."):
            sec11_idx = i
            break

    # We take lines up to Section 11
    body_lines = lines[:sec11_idx]

    # Find where Section 1 starts
    sec1_idx = 0
    for i, line in enumerate(body_lines):
        if line.strip().startswith("## 1. BÖLÜM:"):
            sec1_idx = i
            break

    # Content starting from Section 1
    content_from_sec1 = "\n".join(body_lines[sec1_idx:])

    # 2. Extract sections for Table of Contents
    toc_items = []
    section_pattern = re.compile(r"^##\s+(\d+)\.\s+BÖLÜM:\s+(.+)$", re.MULTILINE)
    for match in section_pattern.finditer(content_from_sec1):
        sec_num = match.group(1)
        sec_title = match.group(2).strip()
        toc_items.append((sec_num, sec_title))

    # Add id attributes to section headings for anchor linking
    def add_section_ids(text):
        def repl(m):
            num = m.group(1)
            title = m.group(2)
            return f'<h2 id="bolum-{num}" class="section-heading"><span class="section-badge">{num}. BÖLÜM</span> {title}</h2>'
        return section_pattern.sub(repl, text)

    # Process GitHub alerts
    def format_alerts(text):
        alert_pattern = re.compile(r"^>\s*\[!(NOTE|WARNING|IMPORTANT|TIP)\]\s*(.*?)(?=\n\n|\n(?=[^>])|$)", re.DOTALL | re.MULTILINE)
        def alert_repl(m):
            atype = m.group(1).lower()
            acontent = m.group(2).replace("\n>", "\n").strip()
            title_map = {
                "note": "BİLGİ NOTU",
                "warning": "DİKKAT / UYARI",
                "important": "ÖNEMLİ KRİTİK ADIM",
                "tip": "İPUCU / OPTİMİZASYON"
            }
            return f'<div class="alert alert-{atype}"><div class="alert-title">{title_map.get(atype, "BİLGİ")}</div>\n\n{acontent}\n\n</div>'
        return alert_pattern.sub(alert_repl, text)

    processed_md = format_alerts(content_from_sec1)
    processed_md = add_section_ids(processed_md)

    # Convert markdown to HTML
    html_body = markdown.markdown(
        processed_md,
        extensions=["tables", "fenced_code"]
    )

    # Build Table of Contents HTML
    toc_html = """
    <div class="toc-container">
        <div class="toc-header">
            <div class="toc-title">İÇİNDEKİLER (BÖLÜM GEÇİŞLERİ)</div>
            <div class="toc-subtitle">Herhangi bir bölüme doğrudan atlamak için aşağıdaki başlıklara tıklayabilirsiniz.</div>
        </div>
        <div class="toc-grid">
    """
    for num, title in toc_items:
        toc_html += f"""
            <a href="#bolum-{num}" class="toc-card">
                <span class="toc-card-num">{num}</span>
                <span class="toc-card-text">{title}</span>
                <span class="toc-card-arrow">➔</span>
            </a>
        """
    toc_html += """
        </div>
    </div>
    """

    # Assemble full HTML document
    full_html = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<title>Otonom Siber Savunma ve Sistem İyileştirme Projesi</title>
<style>
@page {{
    size: A4;
    margin: 18mm 15mm 18mm 15mm;
    @top-right {{
        content: "Otonom Siber Savunma Mimarisi (Bitirme Projesi)";
        font-family: 'Segoe UI', Arial, sans-serif;
        font-size: 8pt;
        color: #64748b;
    }}
    @bottom-center {{
        content: counter(page);
        font-family: 'Segoe UI', Arial, sans-serif;
        font-size: 9pt;
        color: #475569;
        font-weight: bold;
    }}
}}

* {{
    box-sizing: border-box;
}}

body {{
    font-family: 'Segoe UI', Arial, -apple-system, BlinkMacSystemFont, sans-serif;
    color: #1e293b;
    background: #ffffff;
    line-height: 1.55;
    font-size: 10pt;
}}

/* First Page Cover / Layout */
.cover-page {{
    page-break-after: always;
    break-after: page;
}}

.doc-header {{
    border-bottom: 2px solid #0284c7;
    padding-bottom: 12px;
    margin-bottom: 14px;
}}

.doc-title {{
    font-size: 19pt;
    font-weight: 800;
    color: #0f172a;
    line-height: 1.2;
    margin: 0 0 6px 0;
    letter-spacing: -0.5px;
}}

.doc-subtitle {{
    font-size: 11.5pt;
    font-weight: 600;
    color: #0284c7;
    margin: 0 0 10px 0;
}}

.doc-meta {{
    font-size: 8.5pt;
    color: #475569;
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #f8fafc;
    padding: 7px 12px;
    border-radius: 6px;
    border: 1px solid #e2e8f0;
}}

.methodology-note {{
    background: #f0f9ff;
    border: 1px solid #bae6fd;
    border-left: 4px solid #0284c7;
    border-radius: 6px;
    padding: 10px 12px;
    margin-bottom: 18px;
    font-size: 9pt;
    color: #0369a1;
    line-height: 1.45;
}}

.methodology-note b {{
    color: #0c4a6e;
}}

/* Table of Contents */
.toc-container {{
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 14px 16px;
}}

.toc-header {{
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 8px;
    margin-bottom: 10px;
}}

.toc-title {{
    font-size: 12pt;
    font-weight: 800;
    color: #0f172a;
    letter-spacing: 0.5px;
}}

.toc-subtitle {{
    font-size: 8.5pt;
    color: #64748b;
    margin-top: 2px;
}}

.toc-grid {{
    display: flex;
    flex-direction: column;
    gap: 5px;
}}

.toc-card {{
    display: flex;
    align-items: center;
    text-decoration: none;
    background: #ffffff;
    border: 1px solid #e2e8f0;
    padding: 6.5px 10px;
    border-radius: 5px;
    color: #1e293b;
    font-weight: 600;
    font-size: 9pt;
}}

.toc-card-num {{
    background: #0284c7;
    color: #ffffff;
    width: 20px;
    height: 20px;
    border-radius: 4px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 8.5pt;
    font-weight: 800;
    margin-right: 9px;
    flex-shrink: 0;
}}

.toc-card-text {{
    flex-grow: 1;
}}

.toc-card-arrow {{
    color: #0284c7;
    font-weight: bold;
    font-size: 10pt;
}}

/* Section Headings */
.section-heading {{
    page-break-before: always;
    break-before: page;
    font-size: 14pt;
    font-weight: 800;
    color: #0f172a;
    border-bottom: 2px solid #e2e8f0;
    padding-bottom: 6px;
    margin-top: 0;
    margin-bottom: 14px;
    display: flex;
    align-items: center;
    gap: 8px;
}}

.section-badge {{
    background: #0f172a;
    color: #38bdf8;
    font-size: 8.5pt;
    font-weight: 800;
    padding: 2.5px 7px;
    border-radius: 4px;
    font-family: 'Cascadia Code', 'Consolas', monospace;
    letter-spacing: 0.5px;
    vertical-align: middle;
}}

h3 {{
    font-size: 11.5pt;
    font-weight: 700;
    color: #0369a1;
    margin-top: 18px;
    margin-bottom: 6px;
    page-break-after: avoid;
    break-after: avoid;
}}

h4 {{
    font-size: 10.5pt;
    font-weight: 700;
    color: #334155;
    margin-top: 12px;
    margin-bottom: 5px;
    page-break-after: avoid;
    break-after: avoid;
}}

p {{
    margin-top: 0;
    margin-bottom: 8px;
    text-align: justify;
}}

ul, ol {{
    margin-top: 0;
    margin-bottom: 8px;
    padding-left: 20px;
}}

li {{
    margin-bottom: 3.5px;
}}

strong {{
    color: #0f172a;
}}

hr {{
    border: none;
    border-top: 1px solid #e2e8f0;
    margin: 16px 0;
}}

/* Code Blocks */
pre {{
    background: #0f172a !important;
    color: #f8fafc !important;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 10px 12px;
    font-family: 'Cascadia Code', 'Consolas', 'Courier New', monospace;
    font-size: 8.5pt;
    line-height: 1.4;
    overflow-x: auto;
    page-break-inside: avoid;
    break-inside: avoid;
    margin: 10px 0;
}}

code {{
    font-family: 'Cascadia Code', 'Consolas', monospace;
    font-size: 8.5pt;
    background: #f1f5f9;
    color: #0369a1;
    padding: 1px 4.5px;
    border-radius: 3.5px;
    border: 1px solid #e2e8f0;
}}

pre code {{
    background: transparent !important;
    color: inherit !important;
    padding: 0 !important;
    border: none !important;
    font-size: 8.5pt;
}}

/* Tables */
table {{
    width: 100%;
    border-collapse: collapse;
    margin: 12px 0;
    font-size: 8.5pt;
    page-break-inside: avoid;
    break-inside: avoid;
    border: 1px solid #cbd5e1;
}}

th {{
    background: #0f172a;
    color: #ffffff;
    font-weight: 700;
    text-align: left;
    padding: 7px 9px;
    border: 1px solid #334155;
}}

td {{
    padding: 6px 9px;
    border: 1px solid #cbd5e1;
    color: #1e293b;
}}

tr:nth-child(even) td {{
    background: #f8fafc;
}}

/* Custom Alert Boxes */
.alert {{
    border-radius: 6px;
    padding: 10px 12px;
    margin: 12px 0;
    page-break-inside: avoid;
    break-inside: avoid;
    font-size: 9pt;
}}

.alert-title {{
    font-weight: 800;
    font-size: 8.5pt;
    margin-bottom: 4px;
    letter-spacing: 0.5px;
}}

.alert-note {{
    background: #f0f9ff;
    border-left: 4px solid #0284c7;
    color: #0369a1;
}}
.alert-note .alert-title {{ color: #0284c7; }}

.alert-warning {{
    background: #fffbeb;
    border-left: 4px solid #d97706;
    color: #92400e;
}}
.alert-warning .alert-title {{ color: #d97706; }}

.alert-important {{
    background: #faf5ff;
    border-left: 4px solid #7c3aed;
    color: #6b21a8;
}}
.alert-important .alert-title {{ color: #7c3aed; }}

.alert-tip {{
    background: #f0fdf4;
    border-left: 4px solid #16a34a;
    color: #166534;
}}
.alert-tip .alert-title {{ color: #16a34a; }}

blockquote {{
    border-left: 3px solid #cbd5e1;
    margin: 8px 0;
    padding-left: 10px;
    color: #475569;
    font-style: italic;
}}
</style>
</head>
<body>

<div class="cover-page">
    <div class="doc-header">
        <div class="doc-title">OTONOM SİBER SAVUNMA VE SİSTEM İYİLEŞTİRME PROJESİ</div>
        <div class="doc-subtitle">Mikroservis Ağı İçin Çift Ajanlı (LLM ReAct) Güvenlik ve Self-Healing Mimarisi</div>
        <div class="doc-meta">
            <span><b>Kapsam:</b> 1 - 10. Bölümler (Çekirdek Sistem Mimarisi & Kaynak Kod Analizi)</span>
            <span><b>Tarih:</b> 2026</span>
        </div>
    </div>

    <div class="methodology-note">
        <b>Metodoloji Güvencesi:</b> Bu teknik rapor; hiçbir harici dokümantasyona (<code>.md</code>, <code>doc/</code> vb.) itibar edilmeden, doğrudan projenin <b>çalışan gerçek kaynak kodları</b> (<code>docker-compose.yml</code>, <code>gateway/nginx.conf</code>, <code>services/</code> mikroservisleri, <code>simulation/</code> saldırı ve insan modelleri, <code>agents/</code> yapay zeka karar mekanizmaları) satır satır analiz edilerek sıfırdan hazırlanmıştır.
    </div>

    {toc_html}
</div>

<div class="content-body">
{html_body}
</div>

</body>
</html>"""

    # Write HTML file
    os.makedirs("scratch", exist_ok=True)
    html_file = os.path.abspath("scratch/doc_for_pdf.html")
    with open(html_file, "w", encoding="utf-8") as f:
        f.write(full_html)

    # Output PDF path in the root workspace
    pdf_file = os.path.abspath("OTONOM_SAVUNMA_PROJE_OZETI.pdf")

    # Run Edge headless with print-to-pdf
    edge_path = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    cmd = [
        edge_path,
        "--headless",
        "--disable-gpu",
        "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_file}",
        html_file
    ]
    subprocess.run(cmd, check=True)

    # Inspect generated PDF with PyMuPDF
    doc = fitz.open(pdf_file)
    print(f"SUCCESS: Generated {pdf_file}")
    print(f"Total Pages: {doc.page_count}")
    print(f"File Size: {os.path.getsize(pdf_file) / 1024:.1f} KB")

if __name__ == "__main__":
    build_pdf()
