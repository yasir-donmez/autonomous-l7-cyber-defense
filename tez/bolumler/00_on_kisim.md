# ÖNSÖZ

Bu bitirme projesi çalışması, Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği Bölümü lisans programı kapsamında gerçekleştirilmiştir. Modern dağıtık yazılım mimarilerinin ve mikroservis tabanlı uygulamaların karşı karşıya kaldığı Katman 7 siber tehditlere karşı, insan müdahalesine minimum düzeyde ihtiyaç duyan ancak deterministik güvenlik sınırlarıyla denetlenebilen otonom bir savunma sistemi tasarlamak ve doğrulamak bu çalışmanın temel motivasyonunu oluşturmuştur.

Çalışma süresince değerli bilgi, yönlendirme ve eleştirileriyle araştırmanın akademik ve mühendislik kalitesinin şekillenmesine katkı sunan tez danışmanım Prof. Dr. Resul DAŞ hocama saygı ve teşekkürlerimi sunarım. Ayrıca eğitim hayatım boyunca desteklerini esirgemeyen Fırat Üniversitesi Yazılım Mühendisliği Bölümü öğretim üyelerine ve her koşulda yanımda olan aileme en içten teşekkürlerimi iletirim.

Yasir DÖNMEZ  
Elazığ, 2026

# ÖZET

Mikroservis mimarileri çeviklik ve ölçeklenebilirlik sağlasa da dış dünyaya açılan Uygulama Katmanı (Katman 7, L7) Ağ Geçidi üzerinde geniş bir saldırı yüzeyi oluşturmaktadır. Geleneksel imza tabanlı sistemler görülmemiş saldırılara karşı yetersiz kalırken, sabit eşikli kurallar meşru kampanya yoğunluğu (Flash Crowd) ile hacimsel saldırıları sıklıkla karıştırmaktadır. Bu çalışmada, konteyner tabanlı bir mikroservis ağının önünde çalışan Nginx Ağ Geçidi erişim loglarını gerçek zamanlı analiz ederek L7 tehditlerini tespit eden ve sınırlandırılmış özerklik ilkesiyle müdahale uygulayan kapalı döngü bir otonom siber savunma sistemi geliştirilmiştir.

Sistem; Observer, Diagnostician, Verifier, Responder ve Executor bileşenleriyle MAPE-K öz-uyarlamalı kontrol döngüsünü gerçekleştirmektedir. Her üç saniyelik pencerede aktif istemciler için 24 boyutlu istatistiksel ve imza tabanlı öznitelik çıkarılmakta; son sekiz adımdan oluşan 24 saniyelik sekanslar, 1D-CNN, iki katmanlı BiLSTM ve Tek Başlı Toplamsal Zamansal Dikkat katmanlarından oluşan 200.263 parametreli CyberHybridNet modeline toplu olarak aktarılmaktadır. Model trafiği altı sınıfa (`NORMAL`, `FLASH_CROWD`, `L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`) ayırarak dikkat ağırlıklarıyla açıklanabilir kararlar üretmektedir. Çıktılar, korumalı altyapıyı koruyan kırmızı çizgi beyaz listesi ve iki aşamalı nöral güven kapısından (0,65 ve 0,82) geçirilerek HTTP 403 engelleme veya HTTP 429 hız sınırlama biçiminde uygulanmaktadır.

Beş endüstri standardı araç (`k6`, `slowhttptest`, `THC-Hydra`, `ffuf`, `sqlmap`) ve Python motoruyla üretilen 35.177 log satırından derlenen 2.071 sekans üzerinde, sıfır grup sızıntısı ve dört görülmemiş Hold-Out senaryo altında CyberHybridNet %93,96 test doğruluğu, %93,82 Macro F1-skoru, %0,00 meşru yanlış alarm oranı, sıfır çapraz saldırı karışması ve örnek başına 0,0391 ms çıkarım gecikmesi elde etmiştir.

**Anahtar Kelimeler:** Katman 7 Saldırı Tespiti, Otonom Siber Savunma, Derin Öğrenme, Mikroservis Güvenliği, MAPE-K Mimarisi

# ABSTRACT

While microservice architectures improve agility and scalability, they expand the attack surface exposed at the Application Layer (Layer 7, L7) API Gateway. Signature-based intrusion detection struggles against unseen variants, whereas static threshold rules often confuse legitimate flash crowds with volumetric attacks. This thesis presents a closed-loop autonomous cyber defense system that monitors Nginx gateway access logs in real time, detects L7 threats, and enforces bounded-autonomy mitigations across a containerized microservice network.

The architecture implements the MAPE-K control loop through Observer, Diagnostician, Verifier, Responder, and Executor modules. In every three-second window, 24 statistical and signature-based features are extracted per active client, and 24-second sequences of eight steps are evaluated in a single batch by CyberHybridNet—a 200,263-parameter model combining 1D-CNN, a two-layer BiLSTM, and Single-Head Additive Temporal Attention. The model classifies traffic into six classes (`NORMAL`, `FLASH_CROWD`, `L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`) with explainable temporal weights. Predictions pass a deterministic infrastructure allowlist and a two-tier confidence gate (0.65 and 0.82) before applying HTTP 403 blocking or HTTP 429 rate limiting.

Evaluated on 2,071 sequences from 35,177 gateway logs generated with five standard tools (`k6`, `slowhttptest`, `THC-Hydra`, `ffuf`, `sqlmap`) and an asynchronous Python engine under zero group leakage and four unseen hold-out scenarios, CyberHybridNet achieved 93.96% accuracy, 93.82% macro F1-score, 0.00% false positive rate, zero cross-attack confusion, and 0.0391 ms latency per sample.

**Keywords:** Layer 7 Intrusion Detection, Autonomous Cyber Defense, Deep Learning, Microservice Security, MAPE-K Architecture

# KISALTMALAR LİSTESİ

- **1D-CNN:** Tek Boyutlu Evrişimli Sinir Ağı (*One-Dimensional Convolutional Neural Network*)
- **API:** Uygulama Programlama Arayüzü (*Application Programming Interface*)
- **BiLSTM:** Çift Yönlü Uzun Kısa Süreli Bellek (*Bidirectional Long Short-Term Memory*)
- **C2:** Komuta ve Kontrol (*Command and Control*)
- **CV:** Varyasyon Katsayısı (*Coefficient of Variation*)
- **DDoS:** Dağıtık Hizmet Engelleme Saldırısı (*Distributed Denial of Service*)
- **DoS:** Hizmet Engelleme Saldırısı (*Denial of Service*)
- **EDR:** Uç Nokta Tespiti ve Müdahale (*Endpoint Detection and Response*)
- **FPR:** Yanlış Pozitif Oranı (*False Positive Rate*)
- **GELU:** Gauss Hata Doğrusal Birimi (*Gaussian Error Linear Unit*)
- **GPU:** Grafik İşlem Birimi (*Graphics Processing Unit*)
- **HTTP:** Hiper Metin Transfer Protokolü (*Hypertext Transfer Protocol*)
- **IDS:** Saldırı Tespit Sistemi (*Intrusion Detection System*)
- **IP:** İnternet Protokolü (*Internet Protocol*)
- **JSON:** JavaScript Nesne Gösterimi (*JavaScript Object Notation*)
- **JWT:** JSON Web Jetonu (*JSON Web Token*)
- **L7:** Uygulama Katmanı (*Layer 7*, OSI 7. Katman)
- **LLM:** Büyük Dil Modeli (*Large Language Model*)
- **MAPE-K:** İzle-Analiz Et-Planla-Uygula ve Bilgi (*Monitor-Analyze-Plan-Execute over Knowledge*)
- **MITRE ATT&CK:** Çekişmeli Taktikler, Teknikler ve Ortak Bilgi (*Adversarial Tactics, Techniques, and Common Knowledge*)
- **OWASP:** Açık Web Uygulama Güvenliği Projesi (*Open Worldwide Application Security Project*)
- **REST:** Temsili Durum Aktarımı (*Representational State Transfer*)
- **RPS:** Saniye Başına İstek Sayısı (*Requests Per Second*)
- **SQLi:** SQL Enjeksiyonu (*SQL Injection*)
- **TTL:** Yaşam Süresi (*Time to Live*)
- **URI:** Tekdüzen Kaynak Tanımlayıcısı (*Uniform Resource Identifier*)
- **XAI:** Açıklanabilir Yapay Zekâ (*Explainable Artificial Intelligence*)
- **XSS:** Siteler Arası Betik Çalıştırma (*Cross-Site Scripting*)
