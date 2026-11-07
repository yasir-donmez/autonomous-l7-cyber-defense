import os
import subprocess
import fitz

test_html = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<style>
@page { size: A4; margin: 20mm; }
body { font-family: 'Segoe UI', Arial, sans-serif; font-size: 14px; }
</style>
</head>
<body>
<h1>Türkçe Karakter Testi: ÇĞİÖŞÜ çğıöşü</h1>
<p>Bu bir test paragrafıdır: şemsiye, ılık, çiğdem, öğle, üzüm, çağlayan.</p>
</body>
</html>"""

os.makedirs('scratch', exist_ok=True)
with open('scratch/utf8_test.html', 'w', encoding='utf-8') as f:
    f.write(test_html)

edge_path = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
html_path = os.path.abspath('scratch/utf8_test.html')
pdf_path = os.path.abspath('scratch/utf8_test.pdf')

cmd = [edge_path, '--headless', '--disable-gpu', f'--print-to-pdf={pdf_path}', html_path]
res = subprocess.run(cmd, capture_output=True, text=True)

doc = fitz.open(pdf_path)
text = doc[0].get_text()
with open('scratch/extracted.txt', 'w', encoding='utf-8') as f:
    f.write(text)

print("Saved extracted text. Checking length:", len(text))
