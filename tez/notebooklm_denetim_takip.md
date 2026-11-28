# NotebookLM 7 Fazlı Tez Denetim Takip Listesi

> **Amaç:** NotebookLM tarafından yürütülen 7 fazlı tez değerlendirmesindeki tüm geri bildirimlerin kod tabanı (`agents/`, `simulation/`, `gateway/`, `dashboard/`), veri/model çıktıları (`training_report.json`, `.npz`), görseller (`tez/sekiller/`) ve resmi Fırat Üniversitesi şablonu (`tez/MS WORD Bitirme Projesi Şablonu v1.docx`) ile çapraz doğrulamasını ve onaylanan düzeltmeleri tek merkezde kalıcı olarak takip etmek.

---

## Durum Özeti

| Faz | Konu | Denetim Durumu | Onaylı Düzeltme | Uygulama Durumu |
|---|---|---|---|---|
| **Faz 1** | Tez Yapısı, Resmi Şablon & Numaralandırma Hiyerarşisi | Doğrulandı | 4 madde (`1.1`–`1.4`) | **Tamamlandı** |
| **Faz 2** | Mimari & Sistem Tasarımı (Kod ↔ Şekiller ↔ Metin) | Geçti (0 hata) | 0 madde | — |
| **Faz 3** | Veri Boru Hattı, Simülasyon & Sızıntısız Bölme | Geçti (0 hata) | 0 madde | — |
| **Faz 4** | CyberHybridNet & Savunma Ajanları / Algoritma | Geçti (0 hata) | 0 madde | — |
| **Faz 5** | Deneysel Sonuçlar, Karışıklık Matrisi & Metrikler | Geçti (0 hata) | 0 madde | — |
| **Faz 6** | Kaynakça, Atıf Bütünlüğü & Literatür | Doğrulandı | 2 madde (`6.1`–`6.2`) | **Tamamlandı** |
| **Faz 7** | Genel Değerlendirme & Jüri Düzeltme Yol Haritası | Geçti (0 hata) | 0 madde | — |

---

## Faz 1: Şablon Uyumu, Ön Kısım Numaralandırması ve XML Stilleri

- [x] **[1.1] `İLKBOL_BAŞLIKLAR` Mirası ve Numaralandırma Kilidi (`tez/build_thesis.py`)**
  - `İLKBOL_BAŞLIKLAR` stili `Normal` tabanına bağlandı (`basedOn="Normal"`), `<w:numId w:val="0"/>` ile numaralandırma tamamen kapatıldı ve `abstractNumId="0"` eşlemeleri dinamik `style_id` ile güncellendi. Ön sayfa başlıklarının `1.1..1.7` alması ve ana bölümlerin `+1` kayması kalıcı olarak giderildi.

- [x] **[1.2] `SONBOLUM_BAŞLIKLARI` (`Kaynaklar`, `Ekler`) İçindekiler Seviyesi (`tez/build_thesis.py`)**
  - `SONBOLUM_BAŞLIKLARI` stilinden `<w:outlineLvl>` temizlendi, `<w:numId w:val="0"/>` atandı ve `toc 4` sol girinti `0 cm` + `smallCaps=False` yapılarak ana bölüm hizasına oturtuldu.

- [x] **[1.3] `İçindekiler` Başlığı & Romen Rakamı `smallCaps` Temizliği (`tez/build_thesis.py`)**
  - `İçindekiler` başlığı resmi şablondaki gibi `İLKBOL_BAŞLIKLAR` stiline alındı; tüm bölüm alt bilgilerindeki `<w:smallCaps>` biçimleri otomatik temizlendi.

- [x] **[1.4] `Özet` / `Abstract` ≤ 250 Kelime Kuralı (`tez/bolumler/00_on_kisim.md`)**
  - Türkçe `Özet` ve İngilizce `Abstract`, hiçbir nicel veri ve mimari bileşen kaybedilmeden `< 245` kelime sınırına sadeleştirildi.

---

## Faz 2–5 & Faz 7: Teknik Mimari, Veri, Model, Sonuçlar ve Jüri Değerlendirmesi
- **Durum:** NotebookLM her beş fazı da teknik tutarsızlık olmadan onayladı (`Geçti`).

---

## Faz 6: Kaynakça, Atıf Bütünlüğü & Literatür Doğrulaması

- [x] **[6.1] Katı IEEE İlk Görünüş Sıralaması (`tez/bolumler/01_giris.md`–`09_kaynaklar.md`)**
  - Tüm metin içi `[1]`–`[33]` atıfları ve `09_kaynaklar.md` kaynakça listesi deterministik olarak yeniden numaralandırıldı; ilk görünüş sırası baştan sona **`1, 2, 3, ..., 33`** olarak doğrulandı.

- [x] **[6.2] arXiv Kaynaklarına Standart IEEE URL Eklenmesi (`tez/bolumler/09_kaynaklar.md`)**
  - Hendrycks & Gimpel (`arXiv:1606.08415`) ve Ba, Kiros & Hinton (`arXiv:1607.06450`) kayıtlarına IEEE standart `[Online]. Available: https://arxiv.org/abs/...` bağlantıları eklendi.
