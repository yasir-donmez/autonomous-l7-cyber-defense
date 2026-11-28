# 2. KURAMSAL ÇERÇEVE VE LİTERATÜR TARAMASI

Bu bölümde, önerilen otonom L7 siber savunma mimarisinin dayandığı kuramsal temeller ve literatürdeki ilgili çalışmalar beş ana eksende incelenmektedir: mikroservis ve API ağ geçidi güvenliği, Katman 7 saldırı taksonomisi, saldırı tespit sistemleri ve derin öğrenme yaklaşımları, güvenlik veri kümelerinde karşılaşılan metodolojik sorunlar ve son olarak öz-uyarlamalı MAPE-K savunma mimarileri.

## 2.1. Mikroservis Mimarileri ve API Ağ Geçidi Güvenliği

Mikroservis mimarisi, büyük ve karmaşık yazılım uygulamalarının her biri belirli bir iş alanına odaklanan, bağımsız süreçler hâlinde çalışan ve hafif protokoller (çoğunlukla HTTP/REST veya gRPC) üzerinden haberleşen küçük servislere ayrıştırılması esasına dayanmaktadır [1]. Konteynerleştirme teknolojilerinin—özellikle işletim sistemi çekirdeğini paylaşarak hafif sanallaştırma sunan Docker yapısının—yaygınlaşması, mikroservislerin izole ortamlarda tutarlı biçimde paketlenmesini ve çalıştırılmasını standart hâle getirmiştir [9].

Bununla birlikte, servis sayısındaki artış güvenlik yönetimi açısından önemli zorlukları beraberinde getirmektedir. Hannousse ve Yahiouche tarafından gerçekleştirilen sistematik haritalama çalışmasında [1], mikroservis mimarilerinde saldırı yüzeyinin geleneksel tek parça sistemlere göre katlanarak arttığı; kimlik doğrulama, erişim denetimi, servisler arası iletişim ve çalışma zamanı izleme katmanlarının ayrı ayrı korunması gerektiği vurgulanmıştır. Aynı çalışmada, literatürdeki güvenlik çözümlerinin büyük bölümünün API Ağ Geçidi ve servis ağı (*service mesh*) gibi yazılım altyapısı katmanında yoğunlaştığı, ancak aktif müdahale ve otomatik iyileştirme mekanizmalarının erişim denetimi ve denetim kaydı (*auditing*) çalışmalarına kıyasla daha az ele alındığı tespit edilmiştir [1].

API Ağ Geçidi, dış istemciler ile iç mikroservisler arasında duran tek giriş noktası ve Politika Uygulama Noktası (*Policy Enforcement Point*, PEP) olarak görev yapmaktadır. İsteklerin yönlendirilmesi, TLS sonlandırma, JSON Web Jetonu (*JSON Web Token*, JWT) tabanlı kimlik doğrulamanın desteklenmesi, hız sınırlama (*rate limiting*) ve yapılandırılmış erişim loglarının üretilmesi ağ geçidinin temel sorumlulukları arasındadır. Bu konumlandırma sayesinde, her mikroservisin kendi içinde tekrarlayan güvenlik filtreleri yazmasına gerek kalmadan, Katman 7 düzeyindeki tüm kuzey-güney (*north-south*) trafiği ağ geçidinde gözlemlenebilmekte ve gerektiğinde engellenebilmektedir.

## 2.2. Uygulama Katmanı (Katman 7) Saldırı Sınıfları ve MITRE ATT&CK Eşlemesi

Uygulama Katmanı saldırıları, ağ ve taşıma katmanı protokol kurallarına uyumlu biçimde geçerli TCP bağlantıları üzerinden gerçekleştirildiği için paket başlıklarına bakan geleneksel güvenlik duvarları tarafından doğrudan engellenememektedir. Bu çalışmada ele alınan saldırı türleri, açık web güvenliği riskleri listesi OWASP Top 10:2021 [2] ve saldırgan davranışlarını standart bir sözlükte tanımlayan MITRE ATT&CK çerçevesi [3] referans alınarak dört ana saldırı kategorisi ve iki meşru trafik kategorisi altında yapılandırılmıştır.

### 2.2.1. Hacimsel ve Soket Tüketimli L7 DoS ve Flash Crowd Ayrımı

Uygulama Katmanı Hizmet Engelleme (L7 DoS) saldırıları iki temel mekanizma üzerinden hizmet sürekliliğini hedef almaktadır. Birinci mekanizma olan HTTP Flood saldırılarında saldırgan (tek bir kaynaktan veya dağıtık bir botnet üzerinden), sunucu işlemci gücünü, veritabanı bağlantı havuzlarını veya önbellek mekanizmalarını tüketmek amacıyla önbellek atlatma (*cache-buster*) parametreleri ve maliyetli `POST` istekleri içeren yüksek frekanslı HTTP trafiği üretmektedir. İkinci mekanizma ise Cambiaso ve arkadaşları tarafından tanımlanan ve sınıflandırılan Yavaş DoS (*Slow DoS*) saldırılarıdır [10]. *Slowloris* olarak bilinen yöntemde saldırgan, çok düşük bant genişliği kullanarak eksik HTTP başlıkları gönderir ve bağlantıyı kapatmadan bekleterek sunucunun eşzamanlı soket havuzunu kilitler [10]. Nginx gibi ters vekil sunucularda bu durum `client_header_timeout` süresinin aşılmasına ve `408 Request Timeout` yanıtlarının birikmesine yol açmaktadır.

Web trafiği mühendisliğindeki en kritik ayrım problemlerinden biri, L7 DoS saldırılarının meşru ani yoğunluk (*Flash Crowd*) olaylarından ayırt edilmesidir. Jung, Krishnamurthy ve Rabinovich tarafından yapılan öncü çalışmada [11], Flash Crowd olaylarının gerçek dünya kaynaklı ani kullanıcı ilgisi nedeniyle ortaya çıktığı, görünüm itibarıyla yüksek toplam istek hızı ürettiği ancak isteklerin çok sayıda bağımsız istemci IP adresine yayıldığı ve düşük hata oranıyla meşru içerik akışı izlediği ortaya konmuştur [11]. Buna karşılık hacimsel DoS saldırılarında trafik birkaç baskın IP adresinde yoğunlaşmakta, istek zamanlamaları mekanik veya aşırı yoğun bir dağılım göstermekte ve sunucu tarafında gecikme ile hata oranları hızla yükselmektedir.

### 2.2.2. Kimlik Doğrulama Kaba Kuvvet Saldırıları

OWASP Top 10:2021 listesinde A07 (*Identification and Authentication Failures*) kategorisi altında ele alınan kimlik doğrulama zafiyetleri [2], `/auth/login` gibi giriş uç noktalarına yönelik otomatik parola deneme saldırılarını kapsamaktadır. Sözlük saldırısı (MITRE ATT&CK `T1110.001`), sızdırılmış kimlik bilgilerinin denenmesi (*credential stuffing*, `T1110.004`) ve düşük hızda birden fazla hesaba karşı yaygın parolaların denenmesiyle algılama eşiklerinin altında kalmayı amaçlayan parola püskürtme (*password spraying*, `T1110.003`) bu sınıfın başlıca varyantlarıdır [3]. HTTP loglarında ortak imza, ardışık `POST` istekleri sonucunda yüksek oranda `401 Unauthorized` durum kodunun üretilmesidir; ancak düşük hızlı parola püskürtme saldırılarında istek hızının normal insan hızına yakın tutulması nedeniyle basit RPS eşikleri etkisiz kalmaktadır.

### 2.2.3. Web Keşif ve Enjeksiyon Taramaları

Saldırganlar istismar aşamasından önce hedef uygulamanın gizli dizinlerini, yapılandırma dosyalarını (`.env`, `.git`, yedek SQL dökümleri) ve girdi doğrulama açıklarını tespit etmek amacıyla otomatik keşif ve tarama araçları kullanmaktadır. Bu davranışlar OWASP A01 (*Broken Access Control*) ve A03 (*Injection*) kategorileri [2] ile MITRE ATT&CK `T1595.002` (Zafiyet Taraması), `T1595.003` (Kelime Listesi Taraması) ve `T1190` (Halka Açık Uygulama İstismarı) tekniklerine karşılık gelmektedir [3]. HTTP erişim loglarında yüksek `404 Not Found` oranı, yüksek tekil yol oranı, artan URI Shannon entropisi ve SQL enjeksiyonu (SQLi), Siteler Arası Betik Çalıştırma (XSS) ile Yol Geçişi (*Path Traversal*) kalıpları bu sınıfın ayırt edici sinyallerini oluşturmaktadır.

### 2.2.4. Periyodik C2 Haberleşmesi ve Veri Sızdırma

Ele geçirilmiş bir iç veya dış istemci üzerinde çalışan zararlı bileşenler, komuta ve kontrol (C2) sunucularıyla düzenli aralıklarla iletişim kurarak (*beaconing*, `T1071.001`) komut almakta ve hassas verileri uygulama katmanı üzerinden dışarı aktarmaktadır (`T1041`) [3]. Bilge ve arkadaşlarının *DISCLOSURE* çalışması [12] ile Apruzzese ve arkadaşlarının periyodik iletişim analizine ilişkin araştırması [13], içerik incelemesi yapılamadığında veya URL yapısında açık bir zararlı anahtar kelime bulunmadığında dahi, istekler arası zamanlama aralıklarının düzenliliğinin (düşük varyasyon katsayısı, CV) ve aktarılan bayt hacminin otomatik C2 kanallarını insan kaynaklı tarama davranışından ayırmada son derece etkili olduğunu göstermiştir [12], [13].

Tablo 2.1'de bu çalışmada kullanılan kanonik L7 trafik sınıfları ile OWASP ve MITRE ATT&CK referansları özetlenmektedir.

Tablo 2.1. Kanonik L7 trafik sınıflarının güvenlik çerçeveleriyle eşleştirilmesi

| Sınıf Adı | Temel HTTP Davranışı | OWASP Top 10:2021 | MITRE ATT&CK Teknikleri |
|---|---|---|---|
| `NORMAL` | 4 personalı olağan gezinme, nadir `401`/`404` | — | — |
| `FLASH_CROWD` | Çok kaynaklı dağıtık meşru yoğunluk, düşük tekil IP payı | — | — |
| `L7_DOS` | HTTP Flood ve Slowloris (`408`) soket tüketimi | — | `T1499.002`, `T1499.003` |
| `BRUTE_FORCE` | Sözlük, credential stuffing ve password spray (`401`) | A07 | `T1110.001`, `T1110.003`, `T1110.004` |
| `WEB_SCAN` | Dizin fuzzing (`404`) ve SQLi/XSS/Traversal taraması | A01, A03 | `T1595.002`, `T1595.003`, `T1190` |
| `C2_EXFIL` | Düşük CV periyodik beaconing ve büyük boyutlu veri çekimi | — | `T1071.001`, `T1041` |

## 2.3. Saldırı Tespit Sistemleri ve Derin Öğrenme Yaklaşımları

Saldırı Tespit Sistemleri (IDS) literatürde temel olarak imza tabanlı (*signature-based*) ve anomali tabanlı (*anomaly-based*) yaklaşımlar olmak üzere iki ana gruba ayrılmaktadır [14]. İmza tabanlı sistemler bilinen saldırı örüntülerini kural veritabanlarıyla karşılaştırarak düşük yanlış alarm oranıyla yüksek hızda çalışmaktadır; ancak yeni saldırı varyantlarına ve parametre gizlemelerine karşı kural güncellenene kadar kör kalmaktadır. Anomali tabanlı ve makine öğrenmesi destekli sistemler ise trafik davranışını istatistiksel veya nöral temsiller üzerinden öğrenerek görülmemiş saldırı varyantlarını yakalama potansiyeli sunmaktadır [14].

Bununla birlikte, Sommer ve Paxson tarafından yayımlanan klasik değerlendirme çalışmasında [8], makine öğrenmesinin ağ saldırı tespitinde diğer alanlara kıyasla neden daha zorlu olduğu ayrıntılı biçimde ortaya konmuştur. Yazarlar; güvenlikte yanlış pozitif maliyetinin son derece yüksek olduğunu (*asymmetry of errors*), gerçek saldırıların toplam trafik içinde çok küçük bir azınlık oluşturması nedeniyle *temel oran yanılgısı* (*base rate fallacy*) riskinin ortaya çıktığını, statik laboratuvar verileriyle açık dünya dinamizmi arasında büyük uçurum bulunduğunu ve salt anormallik puanının operatörler için anlamsal açıklama (*semantic gap*) sunamadığını vurgulamıştır [8].

Derin öğrenme yaklaşımları, ham veya yarı-yapılandırılmış özniteliklerden hiyerarşik temsiller öğrenebilme yeteneği sayesinde IDS araştırmalarında yaygınlaşmıştır. Mirsky ve arkadaşları tarafından önerilen *Kitsune* [15], çevrimiçi ve denetimsiz biçimde çalışan hafif oto-kodlayıcı (*autoencoder*) topluluğu ile kaynak kısıtlı ağ geçitlerinde düşük gecikmeli anomali tespiti gerçekleştirmiştir. Vinayakumar ve arkadaşları [16] ise çok sayıda klasik makine öğrenmesi algoritmasını derin sinir ağlarıyla (*Scale-Hybrid-IDS-AlertNet*) karşılaştırarak derin mimarilerin yüksek boyutlu ağ telemetrisinde daha güçlü genelleme sağladığını göstermiştir.

Zamansal ve mekânsal örüntülerin bir arada bulunduğu ağ trafiği dizilerinde hibrit derin öğrenme mimarileri öne çıkmaktadır. Evrişimli Sinir Ağları (*Convolutional Neural Networks*, CNN) [17], aynı zaman penceresindeki veya komşu adımlardaki öznitelikler arasındaki yerel korelasyonları yakalamakta etkilidir. Uzun Kısa Süreli Bellek (*Long Short-Term Memory*, LSTM) ağları [18] kapı mekanizmalarıyla gradyan kaybolması sorununu aşarak uzun dönemli bağımlılıkları öğrenirken, Çift Yönlü Yinelemeli Sinir Ağları (*Bidirectional RNN / BiLSTM*) [19] bir pencere dizisini hem ileri hem geri yönde işleyerek oturum bağlamını eksiksiz yakalamaktadır. Bahdanau ve arkadaşları tarafından sekans modelleme için önerilen toplamsal dikkat (*additive attention*) mekanizması [20] ise sabit boyutlu özet vektör darboğazını ortadan kaldırarak her zaman adımına öğrenilebilir bir önem ağırlığı atamaktadır. Nitekim Dai ve arkadaşlarının yakın tarihli çalışmasında [21], CNN, BiLSTM ve dikkat mekanizmasının birleştirildiği bir modelin tekil mimarilere kıyasla sınıf dengesizliği altında daha yüksek doğruluk ve daha düşük yanlış alarm oranı sunduğu gösterilmiştir [21].

## 2.4. Veri Kümesi Sorunları, Veri Sızıntısı ve Kısayol Öğrenmesi

Makine öğrenmesi tabanlı siber güvenlik araştırmalarının güvenilirliği, doğrudan kullanılan veri kümesinin ve deneysel bölme protokolünün sağlamlığına bağlıdır. Literatürde en sık atıf yapılan UNSW-NB15 [22] ve CICIDS2017 [23] veri kümeleri, modern saldırı senaryolarını ve zengin akış özniteliklerini kapsamalarına karşın önemli yapısal eleştirilere konu olmuştur. Engelen, Rimmer ve Joosen [6], CICIDS2017 veri kümesinin ham paket yakalamalarından akış oluşturma ve otomatik etiketleme aşamalarında kritik hatalar bulunduğunu; trafik izlerinin %20'sinden fazlasının yanlış etiketleme veya akış zaman aşımı kusurları nedeniyle yeniden yapılandırılması gerektiğini kanıtlamıştır [6].

Arp ve arkadaşları ise USENIX Security 2022 bildirisinde [5] bilgisayar güvenliğinde makine öğrenmesi çalışmalarını geçersiz kılan on yaygın metodolojik hatayı sistematik olarak incelemiştir. Bu hatalar arasında özellikle şu üçü çalışmamızın tasarımına doğrudan yön vermiştir [5]:
1. **Veri Gözetleme ve Sızıntı (*Data Snooping / Leakage*):** Normalizasyon parametrelerinin tüm veri kümesi üzerinden hesaplanması veya aynı oturuma ait örtüşen zaman pencerelerinin hem eğitim hem de test kümelerine dağıtılması.
2. **Sahte Korelasyonlar ve Yapay İpuçları (*Spurious Correlations*):** Modelin gerçek saldırı davranışı yerine veri üretim aracının bıraktığı yapay bir URL dizgesini veya IP aralığını öğrenmesi.
3. **Kapalı Laboratuvar Değerlendirmesi:** Test kümesinin eğitimle tamamen aynı araç ve hız dağılımından gelmesi nedeniyle modelin gerçek genelleme kapasitesinin ölçülmemesi.

Bu durum, Geirhos ve arkadaşlarının derin sinir ağlarında tanımladığı **kısayol öğrenmesi** (*shortcut learning*) olgusuyla doğrudan örtüşmektedir [7]. Kısayol öğrenmesinde derin ağ, eğitim kaybını en hızlı düşüren yüzeysel bir istatistiksel ipucunu (örneğin yalnızca yavaş veya hızlı istek hızını) öğrenerek aynı dağılımdaki testlerde yüksek doğruluk elde etmekte; ancak farklı bir araç ya da hız profili içeren dağılım dışı (*out-of-distribution*) örneklerle karşılaştığında başarımı keskin biçimde düşmektedir [7]. Bu çalışmada hem veri üretim boru hattında hem de model doğrulama tasarımında söz konusu tuzaklardan kaçınmak için grup bütünlüklü bölme, yalnızca eğitim kümesine dayalı normalizasyon ve dört ayrı Hold-Out senaryo izlenmiştir.

## 2.5. Öz-Uyarlamalı Sistemler, MAPE-K ve Sınırlandırılmış Özerklik

Otonom bilişim kavramı, Kephart ve Chess tarafından 2003 yılında yayımlanan temel makalede [4], artan sistem karmaşıklığı karşısında insan operatör müdahalesini azaltmak üzere kendini yapılandıran, iyileştiren, optimize eden ve koruyan (*Self-CHOP*) sistemler vizyonuyla tanımlanmıştır [4]. Bu vizyonun referans mimari döngüsü olan **MAPE-K** (*Monitor, Analyze, Plan, Execute over Knowledge*); yönetilen kaynaktan sensörler aracılığıyla veri toplayan *İzleme*, durumu modelleyen *Analiz*, iyileştirme kararını oluşturan *Planlama*, eyleyicilerle altyapıyı değiştiren *İcra* ve tüm bu aşamaların ortak başvurduğu *Bilgi Tabanı* bileşenlerinden oluşmaktadır [4].

Siber savunma bağlamında tam otonom sistemlerin önündeki en büyük engel, yanlış bir kararın kritik iç bileşenleri devre dışı bırakabilmesi riskidir. Bu nedenle modern otonom savunma tasarımlarında modelin ürettiği teşhis ile ağ altyapısındaki icra arasına deterministik güvenlik sınırları (*guardrails*) yerleştirilmektedir. Güven skoru eşiklerine dayalı kademeli müdahale (düşük güvende yalnızca gözlem, orta güvende hız sınırlama, yüksek güvende HTTP 403 engelleme) ve asla engellenemeyecek kritik servis adreslerini içeren kırmızı çizgi beyaz listesi (*allowlist*), sınırlandırılmış özerklik ilkesinin somut uygulamasını oluşturmaktadır.

## 2.6. Literatür Karşılaştırması ve Bu Çalışmanın Konumu

Tablo 2.2'de literatürdeki başlıca saldırı tespit ve otonom savunma yaklaşımları ile bu tezin ortaya koyduğu sistemin temel nitelikleri karşılaştırılmaktadır.

Tablo 2.2. Literatürdeki başlıca yaklaşımların ve bu çalışmanın karşılaştırılması

| Çalışma | Veri / Telemetri Kaynağı | Yöntem / Mimari | Hedef Katman | Sızıntısız Hold-Out Araç Testi | Otonom Müdahale & Guardrail |
|---|---|---|---|---|---|
| Mirsky vd. (2018) [15] | Ham ağ paket akışları | Oto-kodlayıcı topluluğu (KitNET) | L3–L4 / Genel | Yok (çevrimiçi anomali) | Yok (yalnızca skor üretimi) |
| Vinayakumar vd. (2019) [16] | KDD99, UNSW-NB15, CICIDS2017 | Çok katmanlı DNN | L3–L4 ağırlıklı | Yok (statik veri bölümü) | Yok |
| Dai vd. (2024) [21] | NSL-KDD, UNSW-NB15, CIC-DDoS2019 | CNN-BiLSTM-Attention + EQL v2 | L3–L4 ağırlıklı | Yok (standart rastgele bölme) | Yok |
| Apruzzese vd. (2017) [13] | Kurumsal NetFlow kayıtları | İstatistiksel periyodiklik analizi | L3–L4 (C2 odaklı) | Kısmi (kampüs ağı izleri) | Yok (analist için gri liste) |
| Hannousse & Yahiouche (2021) [1] | Mikroservis güvenlik taraması | Sistematik literatür analizi | L7 / Mikroservis | — | Çerçeve boşluğu vurgulanmıştır |
| **Bu Çalışma (2026)** | **Gerçek Nginx L7 JSON erişim logları** | **CyberHybridNet (1D-CNN + BiLSTM + Additive Attention)** | **L7 HTTP Ağ Geçidi** | **Var (4 görülmemiş araç/varyant, sıfır grup sızıntısı)** | **Var (MAPE-K, Allowlist Kırmızı Çizgi, Güven Kapısı, Nginx Çevre İcrası)** |

Tablo 2.2'den görüldüğü üzere literatürdeki derin öğrenme tabanlı IDS çalışmalarının büyük çoğunluğu [16], [21] L3–L4 akış veri kümeleri üzerinde çevrimdışı sınıflandırma doğruluğuna odaklanmakta; buna karşın mikroservis L7 ağ geçidi logları üzerinde hem sıfır grup sızıntılı çapraz-araç genellemesi kanıtlayan hem de deterministik guardrail denetimiyle kapalı döngü otonom müdahale uygulayan çalışmalar sınırlıdır. Bu tez, söz konusu boşluğu doldurmak üzere uçtan uca çalışan bir referans mimari ve deneysel değerlendirme sunmaktadır.
