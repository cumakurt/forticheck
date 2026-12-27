# <img src="forticheck/reporting/forticheck.svg" alt="" width="42" height="42"> FortiCheck

[![Lisans: GPL-3.0](https://img.shields.io/badge/Lisans-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

**FortiGate Firewalları için Kurumsal Güvenlik Analizi**

FortiCheck, FortiGate firewall konfigürasyonlarını çevrimdışı (offline) olarak analiz eden; güvenlik açıklarını, hatalı yapılandırmaları ve potansiyel saldırı yollarını tespit eden güçlü bir statik analiz aracıdır. Basit uyumluluk (compliance) araçlarının aksine FortiCheck, ağınızı bir **graf modeli** ile haritalandırarak politikalarınızın *niyetini* ve *etkisini* analiz eder.

---

## Temel Özellikler

*   **Derin Politika Analizi:** Gölge (shadowed) kuralları, gereksiz (redundant) kuralları ve sıralama hatalarını tespit eder.
*   **Saldırı Yolu Simülasyonu:** Çok adımlı saldırı vektörlerini simüle eder (örneğin: İnternet → DMZ → İç Ağ).
*   **Erişim Yüzeyi Analizi:** Güvensiz bölgelerden iç varlıklara açık olan erişimleri belirler.
*   **Kullanıcı ve VPN Denetimi:** MFA ihlallerini, zayıf VPN şifrelemelerini (DES/3DES/MD5) ve eski IKEv1 protokol kullanımlarını tespit eder.
*   **Güvenlik Profili Açıkları:** IPS, AV, Web Filtresi gibi kritik profillerin atanmadığı politikaları bulur.
*   **Kontrol Düzlemi Sıkılaştırması:** Yönetici güvenilir ana bilgisayarları, WAN yönetim açıklığı, uzak günlükleme, SNMP, SSL-VPN, DoS ve local-in politikası, IPsec gücü, VIP yönetim portları ve denetim kapsamını puanlar.
*   **Kimlik ve Platform Kapsamı:** Kimlik ve ISDB politika alanlarını, UTM durumunu, güvenlik profili içeriğini, LDAP/RADIUS/TACACS+, FSSO, SAML, API kullanıcılarını, SSL-VPN portallarını, HA sıkılaştırmasını, otomasyon dikişlerini, açık vekili, kablosuz SSID'leri, sertifikaları, uygulama/DLP/WAF profillerini, multicast ve central SNAT kayıtlarını, BGP/OSPF kimlik doğrulamasını, WAN üzerindeki DHCP ve DNS'i, Security Fabric'i ve GRE veya IKEv1 tünellerini okur.
*   **Ağ, NAT ve Gizli Bilgi Hijyeni:** Arayüz alt ağ çakışmalarını, yinelenen VLAN kimliklerini, iç arayüzlerde açık yönetimi, tanımsız politika/bölge/grup/rota/VIP referanslarını, geçersiz rotaları ve ulaşılamayan ağ geçitlerini tespit eder. VIP çakışmalarını, geniş port yönlendirmelerini, kullanılmayan VIP'leri ve tanımsız IP havuzlarını denetler. Gizli değerleri asla tekrar etmeden düz metin kimlik bilgisi alanlarını, gömülü özel anahtarları ve zayıf SNMP topluluklarını raporlar. CLI, HTML/JSON/PDF raporları, Excel/Word dışa aktarımları ve portal inceleme görünümü aynı sonuçları paylaşır; portal CLI düzeltme betiğini indirebilir.
*   **Yazılım Sürümü Zafiyet Eşleştirmesi:** Yedek başlığındaki FortiOS model, build ve sürümünü okur; NVD sürüm aralıkları bu sürümü etkileyen bilinen CVE'leri CVSS, CWE, CISA KEV durumu, etkilenen aralıklar ve Fortinet/NVD bağlantılarıyla listeler. Sonuçlar bulgularda, portal Zafiyetler görünümünde ve HTML/JSON/PDF/Excel/Word çıktılarında yer alır. Gömülü besleme NVD CVE API 2.0 ve CISA KEV verisinden üretilir; yerel bir besleme dosyası için `FORTICHECK_VULNDB` değişkenini kullanın.
*   **Parola Politikası ve İleri Analiz Görünümleri:** **Kullanıcılar** ve **Kapsam** ekranları yapılandırılmış sistem parola politikasını (durum, asgari uzunluk, karakter sınıfları, karmaşıklık ve geçerlilik) kullanıcı atamalarıyla birlikte gösterir. **İleri analiz** bulguları tıklanabilir; açılan ayrıntı penceresinde ilgili güvenlik duvarı kuralları, seçiciler, günlükleme, zamanlama ve yönetişim alanları listelenir. Yazılım sürümü CVE'leri CVSS vektörü, CWE, KEV bilgisi, etkilenen aralıklar, düzeltme ve başvurularla portal üzerinde ayrıntı penceresinde açılır. Genel bakış kartları ilgili analiz bölümüne gider.
*   **Bağlam Duyarlı Risk Puanlama:** Her bulguya erişim açıklığı, varlık hassasiyeti ve güven seviyelerine göre 0-100 arası bir risk skoru atar.
*   **Profesyonel Raporlama:** Yönetim ve teknik ekipler için uygun, bağımsız çalışan, interaktif bir HTML raporu oluşturur. Bulgulardaki MITRE ATT&CK teknik ve taktikleri yeni sekmede ilgili attack.mitre.org sayfasını açan tıklanabilir bağlantılardır. Portal gezinmesi ve kart başlıkları uygulamayla birlikte gelen özgün FortiCheck SVG işaretlerini kullanır.

## Kurulum

### Linux için hızlı kurulum

Proje dizininde çalıştırın.

```sh
./install.sh
forticheck
```

`./install.sh` bağımlılıkları yerel `.venv` ortamına kurar ve `~/.local/bin/forticheck` bağlantısını oluşturur. Zorunlu ortam değişkeni yoktur. Kabuk profiliniz ve mevcut bağlantılarınız korunur. `~/.local/bin` arama yolunda yoksa kurulum sonunda gösterilen `export PATH` komutunu çalıştırın. Her durumda proje dizininden `.venv/bin/forticheck --help` çalışır.

- Kurulum kısa bir özet gösterir. Ayrıntılar ve örnekler için `./install.sh --verbose`, komut yardımını dosyaya kaydetmek için `forticheck --help > forticheck-help.txt` kullanın.
- Önceki kurulumdan sonra `command not found` hatası alırsanız proje dizininde `./install.sh --link-only` çalıştırın. Paket indirmez. Zsh aynı adlı alt dizine geçtiyse önce `cd ..` ile proje dizinine dönün.
- Yalnızca sanal ortama kurmak için `./install.sh --no-link` kullanın. Ardından `. .venv/bin/activate` ile ortamı etkinleştirebilirsiniz.

- `--demo` her seferinde yeni bir `forticheck-demo.*` dizinine HTML, JSON, HTML raporunun PDF çıktısı ve tüm komutların yardım metnini yazar. `--dev` test araçlarını ekler. PDF, aynı HTML raporu yazdırılarak üretilir ve Chromium veya Google Chrome ister. Tarayıcı `PATH` üzerinde değilse `FORTICHECK_CHROMIUM` verin.
- Kurulum için root veya sudo yetkisi gerekir. Kendi hesabınızdan `./install.sh` çalıştırdığınızda betik başlangıçta `sudo -v` ile yetkinizi doğrular. Bu kontrol `--no-system` ve `--link-only` için de geçerlidir.
- POSIX `sh` ile çalışır. Önce Python 3.11+ ve venv, virtualenv veya uv aranır. Eksikse apt-get, apk, zypper, dnf, microdnf, yum, pacman, xbps-install veya emerge ile sistem paketleri kurulmaya çalışılır. `--no-system` sistem paketlerinin kurulumunu atlar.
- Standart dışı dizinler için `FORTICHECK_PYTHON=/yol/python3 FORTICHECK_VENV=/yol/ortam ./install.sh` kullanılabilir. Kurulum paket kaynaklarına erişim gerektirir. Raporlama çevrimdışıdır. Dağıtım, mimari ve depo sürümleri otomatik kurulumu etkileyebilir.

### Yerel web paneli ve SQLite

`forticheck` yerel sunucuyu başlatır ve hazır olduğunda [paneli](http://127.0.0.1:8787) tarayıcıda açar. Tarayıcı açılmıyorsa terminaldeki adresi kullanın. Sunucuyu durdurmak için `Ctrl+C` tuşlarına basın. Tarayıcı açmadan çalıştırmak için `forticheck serve` kullanın.

İlk açılışta veritabanında hiç hesap yoksa FortiCheck `admin` hesabını ve rastgele bir parola oluşturur. `forticheck serve` mevcut yönetici kullanıcı adını ve parolasını ekrana yazar. Girişten sonra üst çubuktaki anahtar düğmesinden kendi parolanızı değiştirin. Sonraki açılışlarda aynı hesap korunur ve güncel parola yeniden yazılır.

Docker ve yerel kurulumlarda yeni hesaplar için **iki adımlı doğrulama (MFA)** kapalıdır. Kullanıcı adınız ve parolanızla giriş yapın. MFA’yı açmak için üst çubuktaki kalkan simgesinden **İki adımlı doğrulama → Kurulumu başlat** seçeneğini kullanın. Anahtarı doğrulama uygulamanıza ekleyin, altı haneli kodu girin ve **Etkinleştir** düğmesine basın. Sonraki girişlerde parola doğrulandıktan sonra kod istenir.

Çıktı bir dosyaya veya başka bir programa yönlendirilirse ilk parola üretilmez. Bu durumda önce terminalde `forticheck account --name admin` ile hesap oluşturun. Aynı komut mevcut yöneticinin parolasını sıfırlar. Parolanız 12–256 karakter olmalıdır.

Türkçe ve İngilizce dil seçimi web paneli ve panelden oluşturulan raporlar için geçerlidir.

![Sentetik altı cihazlık filoyla FortiCheck genel bakış](img/tr/portal.png)

Bu bölümdeki ekran görüntüleri sentetik cihaz adları, örnek yedekler ve üretilmiş geçmiş kullanır. Üretim ortamındaki bir güvenlik duvarını göstermez.

1. **Yedek yükle** ile bir cihaz adı ve yapılandırma yedeği seçin. İsterseniz [örnek kayıt dosyasını](governance.example.yaml) kendi değerlerinizle düzenleyip ekleyin. Karşılaştırmalar için her yüklemede aynı cihaz adını ve aynı kapsamı kullanın. Yükleme, `forticheck analyze` ile aynı güvenlik analizini çalıştırır, bulgu aksiyonlarını kaydeder ve raporu **Analizler** arşivine yazar. İsteğe bağlı bölge güven YAML’ı, özel kural dosyası, taban yedek, HA eşleri, sertifikalar, en düşük önem ve güvenilir SHA-256 eklenebilir.
2. **Cihazlar** ekranına envanter numarası, lisans ve destek bitiş tarihlerini girin. Panel son iki kaydı karşılaştırır. Aylık grafik, veri bulunan son 12 ayda her cihazın o aydaki son ölçümünü kullanır. Denetçi ve yöneticiler **Cihazlar** ekranından cihazı ve analizlerini, **Analizler** ekranından tek bir analizi silebilir.
3. **Analizler** ekranından CLI ile aynı seçeneklerle `analyze`, `manage`, `diff` veya yalnızca kural incelemesi çalıştırın; hedef IP listesi, yalnızca hedef kurallar, kabul edilen risk YAML’ı, tüm VDOM’lar ve isteğe bağlı şifreli yedek saklama da kullanılabilir. Mevcut HTML/JSON raporlarını içe aktarın, kayıtlı bir taramayı topoloji, değişim, senaryo, IPv6, VDOM, risk, önem, kategori, CIS, **Zafiyetler** (FortiOS sürümü CVE eşleşmeleri, KEV işaretleri ve NVD/Fortinet bağlantıları), yol, maruziyet, hedef ve kural envanteri grafiklerinin bulunduğu görsel inceleme ekranında açın ve HTML, JSON, PDF, Excel veya Word indirin. CLI `analyze`, `manage` ve `diff` `--no-portal` verilmedikçe bu arşive de yazar. `forticheck analyze --all-vdoms` iç içe yedekteki her VDOM’u ayrıca puanlar.

**Panel ekranları**

| Oturum açma | Cihazlar |
|---|---|
| ![Panel oturum açma](img/tr/portal-login.png) | ![Sentetik cihaz karşılaştırması](img/tr/portal-devices.png) |

| Yönetişim eğilimi | Analiz arşivi |
|---|---|
| ![Yönetişim eğilimi ve kanıt kapsamı](img/tr/portal-trend.png) | ![Sentetik taramalarla analiz arşivi](img/tr/portal-archive.png) |

| Yeni analiz | İnceleme özeti |
|---|---|
| ![Analiz çalıştırma formu](img/tr/portal-analyses.png) | ![Analiz risk ve önem grafikleri](img/tr/portal-analysis.png) |

| Bulgular | Saldırı yolları |
|---|---|
| ![CVE ayrıntılı bulgu listesi](img/tr/portal-findings.png) | ![Saldırı yolu topolojisi](img/tr/portal-paths.png) |

| Maruziyet | Kural denetimi |
|---|---|
| ![Bölge maruziyet matrisi](img/tr/portal-exposure.png) | ![Kural denetimi işaretleri](img/tr/portal-rules.png) |

| Sıkılaştırma | Zafiyetler |
|---|---|
| ![Kontrol düzlemi sıkılaştırması](img/tr/portal-hardening.png) | ![Yazılım sürümü CVE eşleşmeleri](img/tr/portal-vulnerabilities.png) |

| Görevler | Raporlar |
|---|---|
| ![Bulgu görevleri](img/tr/portal-tasks.png) | ![Filo rapor dışa aktarma](img/tr/portal-reports.png) |

![Zamanlanmış raporlar](img/tr/portal-schedules.png)

**Cihaz geçmişi ve kural denetimi**

**Cihazlar** tüm cihazlarla açılır. Bir cihazın adına tıklayınca yalnızca o adla kaydedilen analizler listelenir. **Arşivlenenler** kutusunu işaretleyerek arşive kaldırılmış kayıtları görebilirsiniz. **Tüm cihazları göster** filtreyi temizler. Yeni yüklemede farklı cihazlar için farklı adlar seçin.

**Analizler → Aç → Kural denetimi** bölümünde VDOM, kural adı, numara, nesne veya servise göre arama yapabilirsiniz. Bir satırı açarak eşleşen önceki kuralı ve kayıtlı bulguları inceleyin. **Analizler → Kural incelemesi** tam güvenlik taraması olmadan yedeği denetler. Eski JSON raporları yalnızca kaydedilmiş alanları gösterir. İsteğe bağlı şifreli yedek saklama varsayılan olarak kapalıdır; açılırsa yedek 30 gün tutulur, tarama yeniden çalıştırılabilir ve senaryo canlı hesaplanabilir.

```sh
forticheck rules -c tests/samples/rule_review.conf --check action-conflict
forticheck rules -c tests/samples/rule_review.conf --vdom root --policy 3 -f json
forticheck analyze -c tests/samples/rule_review.conf -f both -o denetim.html
```

- `rules` çevrimdışı çalışır ve standart çıktıya yazar. `analyze` ve `manage` raporlarında aynı sonuçlar `management.rule_audit` altında bulunur. CLI `analyze` ve `manage` istenen yerel biçimi yazar. Portal arşivi görsel inceleme için her zaman HTML, JSON ve PDF saklar. CLI `diff` JSON, HTML ve PDF üretir.
- Giriş ve çıkış arayüzü, kaynak, hedef ve servis listeleri sıra bağımsız karşılaştırılır. Zamanlama, terslemeler ve seçili diğer koşullar dikkate alınır. Aynı koşullardaki farklı kararlar, tekrarlar, farklı işlem ayarları, tek seçim alanında ayrılan benzer kurallar ve farklı adlı ama aynı içeriğe çözülen nesneler işaretlenir. Satırlar önceki kurallardan örnek gösterir. Canlı erişim bu karşılaştırmadan çıkarılamaz.
- İzinlerde açıkça kullanılan `any` ve `all`, kapatılmış günlük ve UTM ayarları ayrıca belirtilir. Beş alandaki geniş izin başka kısıtların bulunmadığı anlamına gelmez. Eksik seçim alanlı ve devre dışı kurallar eşleştirmeye katılmaz. Bu göstergeler CIS veya risk puanını değiştirmez.
- **Bitiş tarihleri** etkin politikaların [sona erme tarihlerini](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/656084/firewall-policy) ve doğrudan bağlı [tek seferlik zamanlamaları](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/260188243/config-firewall-schedule-onetime) ayrı gösterir. UTC alanı varsa önceliklidir. Yerel tarihler saat dilimi dönüşümü olmadan raporun UTC günüyle karşılaştırılır. `expiry_warning_days` varsayılan olarak 30 gündür.
- **SD-WAN** etkin üyelere açıkça atanmış sağlık kontrollerini gösterir. [`set members 0`](https://community.fortinet.com/fortigate-3/technical-tip-the-meaning-of-zero-value-in-performance-sla-sd-wan-members-153854) tüm üyeleri kapsar. Canlı bağlantı veya SLA ölçümü yapılmaz.

**Yetkiler ve veri saklama**

- `viewer` analiz ayrıntıları dahil maskeli verileri okuyabilir. `auditor` ayrıca yedek yükler, cihazları ve kayıtları düzenler, analiz dosyalarını indirebilir. `admin` kullanıcıları, renk ve logoyu yönetir, denetim kaydını görür.
- Panel, şifreli saklama istenmedikçe ham yapılandırmayı veritabanına yazmaz. Cihaz bilgileri, ölçümler, görevler, hesaplar, oturumlar, denetim kayıtları ve planlanan raporlar `.forticheck/portal.sqlite` içinde saklanır. Portal analiz ve yönetim çalıştırmaları yönetim geçmişini `.forticheck/portal.history.sqlite` dosyasına yazar ve veritabanının yanındaki kabul edilmiş risk dosyalarını yükler. Bu dosyayı, yanındaki anahtar dosyasını ve çıktıları gizli tutun. Farklı dizinlerden çalıştırırken `FORTICHECK_DB` değişkenine mutlak yol verin veya her komutta aynı `--db` yolunu kullanın. CLI için `--history` ayrı bir dosyadır.
- **Görevler**, **Raporlar** ve yöneticiler için **Zamanlamalar** sayfaları çalışma alanını tamamlar. Görevler filtreleme, düzenleme, gecikmiş kayıt seçimi ve CSV dışa aktarma sunar. Raporlar aynı maskeli veya maskesiz veriden filo ya da tek cihaz için HTML, PDF, Excel ve Word üretir. Zamanlamalar plan oluşturur, duraklatır, sürdürür ve iptal eder; vadesi gelenleri hemen çalıştırır ve üretilen dosyaları indirir. Her planın son 12 maskeli raporu yerel olarak saklanır; aralık 1–365 gündür. Planlama cihazdan yedek almaz. `FORTICHECK_WEBHOOK_URL` ve/veya `FORTICHECK_SMTP_HOST` (`FORTICHECK_SMTP_PORT`, `FORTICHECK_SMTP_USER`, `FORTICHECK_SMTP_PASSWORD`, `FORTICHECK_SMTP_FROM`, `FORTICHECK_SMTP_TO`, `FORTICHECK_SMTP_TLS`) ayarlanırsa üretilen raporlar webhook veya SMTP ile teslim edilir. Teslim hatası yerel raporu kaybetmeden günlüğe yazılır.
- Oturum açmış her kullanıcı üst çubuktan kendi parolasını değiştirebilir ve isteğe bağlı RFC 6238 TOTP doğrulayıcı ekleyebilir. Yöneticiler **Kullanıcılar** sayfasından diğer aktif oturumları kapatabilir ve **Veri yönetimi** altından tutarlı bir SQLite kopyası indirip geri yükleyebilir. Şema sürümü `schema_meta` tablosunda tutulur; geri yükleme veritabanını değiştirmeden önce dosyayı doğrular. Chromium bulunamazsa yükleme ve karşılaştırma işlemleri başarısız olmak yerine HTML ve JSON çıktılarıyla tamamlanır.
- `GET /api/health` kimlik doğrulaması istemeden sürüm, zamanlayıcı durumu ve veritabanı erişilebilirliği döndürür. Docker Compose sağlık kontrolü bu uç noktayı kullanır.

**Ölçüm kapsamı ve raporlar**

- **Raporlar** üst çubukta seçilen cihazı veya tüm filoyu kullanır. Risk ve CIS, değeri bulunan cihazların ortalamasıdır. Bulgu ve CVE eşleşmeleri toplanır. Benzersiz CVE sayısı için tüm ilgili kayıtlarda CVE kimliklerinin bulunması gerekir.
- **Analizler** içinde bir kaydı açıp özgün çıktıyı, yönetici özetini veya teknik raporu seçebilirsiniz. Özet ve teknik profil için HTML, PDF, Excel ve Word aynı verileri kullanır. Başlıklar ve arayüz terimleri seçili dilde gösterilir. Kaydedilmiş bulguların metni, JSON ve arşivdeki özgün dosyalar korunur.
- Önem filtresi görünen bulguları sınırlar. Puanlar tam değerlendirmeye aittir. Kapsamlar farklıysa veya filtrelenmiş eski bir kayıtta eksiksiz bulgu listesi yoksa değişim hesabı yapılmaz. Yönetim kaydı, son analiz puanlarını ve analiz tarihini korur.
- Şifreli saklamayı seçtiğinizde taban yedeği, HA eşleri ve harici sertifikalar da yapılandırmayla birlikte saklanır. Yeniden analiz için aynı anahtar dosyası gerekir. Geri yükleme önce geçici bir kopyada doğrulanır. Başarılı değişimden önce sunucudaki mevcut veritabanının tek bir kopyası `portal.sqlite.previous` olarak saklanır. Veritabanı dışındaki geçmiş ve anahtar dosyalarını ayrıca yedekleyin. Paneli sıfırlamak kurtarma kopyasını da siler.

**Kontrol eşleştirmeleri**

Raporlama API’si, [ISO 27001 A.8.9](https://www.isms.online/iso-27001/annex-a-2022/8-9-configuration-management-2022/) için açıklama oranını, [NIST CSF PR.PS-01](https://nvlpubs.nist.gov/nistpubs/IR/2025/NIST.IR.8183r2.ipd.pdf#page=52) için yönetişim oranını, [PCI DSS 1.2.2 ve 1.2.7](https://listings.pcisecuritystandards.org/documents/PCI-DSS-v3-2-1-to-v4-0-Summary-of-Changes-r1.pdf#page=9) için onay kaydı ve geçerli inceleme tarihi oranlarını gösterir. Bunlar sınırlı kanıt göstergeleridir. Yeni raporlarda [inceleme kanıtı](https://listings.pcisecuritystandards.org/documents/PCI-DSS-v4-0-SAQ-A-EP.pdf#page=17) için son incelemenin yükleme tarihinde en fazla altı takvim ayı önce yapılmış olması ve sonraki inceleme tarihinin geçmemesi gerekir. Önceki dönemlerin düzenliliği doğrulanmaz. **Sahiplik** ayrı bir iç kontroldür. Puanlar her cihazın son yüklemesi esas alınarak hesaplanır. Görev kapatmak veya istisna tanımlamak kanıtı değiştirmez. Sonuçlar uygunluk belgesi yerine geçmez.

**Yerel API ve geliştirme**

Şema `/openapi.json` adresindedir. Yazma isteklerine `X-FortiCheck: 1` başlığı ekleyin. `POST /api/login` isteğinde `name` ve `password` alanlarını JSON olarak gönderin. MFA etkinse ve kod gönderilmediyse `401` ve `{"detail":"totp_required"}` döner. Aynı isteğe altı haneli kodu `code` alanında metin olarak ekleyip tekrar gönderin. Başarılı girişten sonra oturum çerezini kullanın.

- `GET /api/dashboard?compact=true` görev satırlarını yüklemeden özet döndürür. Yönetici görünümleri için `view=accounts` veya `view=schedules` ekleyin. Parametresiz çağrı tam yanıtı korur.
- `GET /api/tasks?offset=0&limit=50` görevleri sayfalı döndürür. `device`, `status`, `late` ve `q` filtreleri desteklenir. Sayfa başına üst sınır 500 kayıttır.
- `GET /api/analyses/{id}/files/{fmt}?lang=tr&profile=technical` ile kayıtlı analizden rapor alın. Profil seçenekleri `archive`, `technical` ve `executive` değerleridir.
- `POST /api/import` form alanları `name`, `backup` (en çok 8 MB) ve isteğe bağlı `metadata_file` (en çok 512 kB), `zones_trust`, `rules`, `baseline`, `peers`, `certificates`, `min_severity`, `checksum`, `targets`, `exceptions`, `targets_text`, `only_target`, `vdom`, `all_vdoms` ve `retain_backup` alır.
- `GET /api/analyses` analyze, manage ve diff raporlarını listeler. `?device=1` tam cihaz kimliğine göre süzer. `GET /api/analyses/{id}` portal incelemesi için saklanan JSON’u döndürür. `POST /api/analyses/analyze`, `/manage`, `/diff`, `/import` ve `/rules` CLI ile aynı boru hattını çalıştırır. Analyze indirmeleri üretilmiş `xlsx` ve `docx` dosyalarını da içerir. `POST /api/analyses/{id}/what-if` ve `/rerun` saklanmış yedek ister. `DELETE /api/analyses/{id}` bir analizi siler. `DELETE /api/devices/{id}` cihazı, gözlemlerini, kayıtlarını, zamanlamalarını ve analizlerini siler. `DELETE /api/schedules/{id}` bir zamanlamayı iptal eder ve ürettiği dosyaları kaldırır.
- `GET /api/compliance/{control}` `documentation`, `governance`, `approval`, `ownership` veya `reviews` için politika kanıtını döndürür.
- `PUT /api/tasks/{key}` güncel `version` değerini ister. Eski sürümde güncel kaydı yeniden okuyun.
- `POST /api/password` mevcut parolayı doğrulayarak oturum açmış kullanıcının parolasını değiştirir. `DELETE /api/accounts/{name}/sessions` bir hesabın diğer oturumlarını kapatır. `GET /api/audit` `actor`, `event`, `q`, `start`, `end`, `offset` ve `limit` filtrelerini destekler. `GET /api/backup` tutarlı SQLite kopyası indirir, `POST /api/restore` doğrulayarak geri yükler.
- `GET /api/reports/{fmt}?lang=tr&audience=technical&masked=true` `html`, `pdf`, `xlsx` veya `docx` biçimlerini seçili cihaz ya da filo için üretir. `GET /api/analyses/{id}/bundle` mevcut biçimlerin ZIP paketini döndürür; `POST /api/analyses/{id}/what-if` birden fazla `policy_id` alanını destekler.

Uygulama yerel bağlantı için ayarlıdır. HTTPS üzerinden kullanıyorsanız `FORTICHECK_HTTPS=true` ile güvenli oturum çerezini etkinleştirin. `FORTICHECK_HOSTS` virgülle ayrılmış izinli sunucu adlarını belirler. Derlenmiş arayüz pakete dahildir. Arayüz kaynaklarını değiştirdiğinizde `cd frontend && npm ci && npm run build` çalıştırın.

### Docker Compose ile web paneli

```sh
docker compose build
docker compose run --rm portal account --name admin
docker compose up -d --wait
```

[Paneli açın](http://127.0.0.1:8787). SQLite dosyası `portal-data` birimindeki `/data/portal.sqlite` yolundadır. `docker compose down` veriyi korur. `-v` seçeneği birimi siler. İmaj, portal ve CLI PDF çıktısının aynı HTML raporu yazdırması için Chromium içerir.

### Yönetim paneli

```sh
forticheck manage -c sample_fortigate_all_findings.conf -f both -o yonetim.html \
  --governance governance.example.yaml --device-key demo --history demo.sqlite \
  --executive-pdf yonetici.pdf
```

- `manage` çevrimdışı envanter ve yönetim raporu üretir. `analyze` aynı seçenekleri destekler. İç içe VDOM yedekleri seçilen `--vdom` için puanlanır (varsayılan `root`). Yinelenen politika tablosu veya yapısal hata olduğunda yalnızca yönetim raporu sunulur. Bu modda güvenlik ve CIS puanı üretilmez.
- `--baseline onayli.conf` ve tekrarlanabilen `--ha-peer uye.conf` politika sırasını, seçili politika alanlarını, arayüz, bölge, rota, adres, servis ve HA grup bilgilerini karşılaştırır. Tam dosya eşitliği veya canlı HA durumu hakkında karar vermez. Alanlar `forticheck/management/inventory.py` içinde listelenir.
- `--expected-sha256` bağımsız, güvenilen bir kaynaktan alınan 64 haneli özeti bekler. Verilmezse özet yalnızca hesaplanır. Yapı veya özet hatası varsa rapor yazılır, geçmiş güncellenmez ve komut hata koduyla biter.
- Kapsam, işlenen politika kayıtlarının bildirilen kayıtlara oranıdır. Yönetişim oranı, işlenen politikalar arasında ad, açıklama, sahiplik, onay ve gözden geçirme kontrollerini karşılayanların payıdır. Eksik kanıt bekleyen iş sayılır. Politika yoksa oran gösterilmez.
- Örnek YAML dosyasındaki kayıtlar temsilidir. İlk rapordaki `Action IDs` listesinden istisna hedefini birebir kopyalayın. Onaylayan, gerekçe ve bitiş tarihi gerekir. Bitiş günü UTC olarak dahildir. Aktif istisna bekleyen sayısını azaltır, bulguları veya puanları silmez.
- Yedekteki açık sertifikalar ve tekrarlanabilen `--certificate dosya.pem` / DER girdileri için UTC gününe göre süre ve yenileme takvimi oluşturulur. Zincir doğrulaması yapılmaz.
- Geçmiş isteğe bağlıdır. SQLite, cihaz ve çalışma modu başına son envanterin kimliklerini ve alan özetlerini, açık iş kimliklerini ve dönem sayılarını saklar. Ham yapılandırmayı saklamaz. Aynı cihaz anahtarını, kapsamı ve ek girdileri kullanın. İlk çalışmada mevcut işler açılmış sayılır. Kapanış, işin sonraki çalışmada görülmemesidir. Süre iki gözlem arasındaki gün sayısıdır. Son 12 gözlem ayı gösterilir. Raporları, kayıt dosyalarını ve veritabanını gizli tutun.

### Elle kurulum

Gereksinimler: Python 3.11+

**requirements.txt ile kurulum**

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
pip install -r requirements.txt
pip install -e .
```

- `pip install -r requirements.txt` çalışma zamanı bağımlılıklarını yükler.
- `pip install -e .` FortiCheck’i düzenlenebilir modda kurar ve `forticheck` komutunu kullanıma açar. Normal kurulum için `pip install .` kullanın.

**Poetry ile kurulum**

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
poetry install
```

**GitHub üzerinden kurulum**

```bash
pip install git+https://github.com/cumakurt/forticheck.git
```

Geliştirme (test, lint) için Poetry veya `pip install -e ".[dev]"` kullanın.

## Docker

FortiCheck, makinenize Python veya bağımlılık kurmadan Docker ile çalıştırılabilir. Sadece Docker kurulu olmalıdır.

### Görüntüyü derleme

Proje kök dizininde:

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
make docker-build
# veya: docker build -t forticheck:latest .
```

### Hızlı başlangıç

Config dosyanızı mevcut dizine koyun, dizini `/workspace` olarak bağlayın ve çalıştırın:

```bash
# Config ve rapor mevcut dizinde (önerilen)
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze -c sample_fortigate.conf -o /workspace/rapor.html
# Rapor: ./rapor.html
```

### Raporların yazıldığı yer

Konteyner `/workspace` dizinini kullanır. **Config dosyasının görünmesi ve raporun host'a yazılması için mevcut dizininizi bağlamanız gerekir:**

| Amaç | Mount | Config | Çıktı |
|------|--------|--------|--------|
| Mevcut dizin | `-v $(pwd):/workspace` | `-c sample.conf` veya `-c /workspace/sample.conf` | `-o /workspace/rapor.html` |
| Host'un /tmp'i | `-v /tmp:/tmp` | Config /tmp içinde olmalı | `-o /tmp/rapor.html` |

> **Not:** Bazı sistemlerde `/tmp` dizinine yazarken izin hatası alınabilir. Çıktı için `/workspace` (mevcut dizin) kullanmanız önerilir.

### Örnek: Make ile

```bash
make docker-build
make docker-run CONFIG=sample_fortigate.conf
# Rapor: ./forticheck_report.html (varsayılan)

make docker-run CONFIG=sample_fortigate.conf OUTPUT=denetim.html
# Rapor: ./denetim.html
```

### Örnek: Rapor mevcut dizinde

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze -c /workspace/fortigate.conf -o /workspace/denetim_raporu.html
# Rapor: ./denetim_raporu.html
```

### Örnek: Rapor /tmp içinde

```bash
cp /path/to/fortigate.conf /tmp/
docker run --rm -v /tmp:/tmp forticheck:latest analyze -c /tmp/fortigate.conf -o /tmp/forticheck_rapor.html
# Ana makinede rapor: /tmp/forticheck_rapor.html
```

### Örnek: HTML + JSON, özel trust ve kurallar

Config, isteğe bağlı `trust_levels.yaml` ve `custom_rules.yaml` dosyalarının bulunduğu dizini bağlayın; çıktıyı aynı dizine yazdırın.

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze \
  -c /workspace/fortigate.conf \
  -o /workspace/denetim \
  -f both \
  --zones-trust /workspace/trust_levels.yaml \
  --rules /workspace/custom_rules.yaml
# Oluşan dosyalar: ./denetim.html ve ./denetim.json
```

### Örnek: Config diff (Docker)

İki config’i içeren dizini bağlayın; diff JSON çıktısını aynı dizine verin.

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest diff \
  --before /workspace/eski.conf \
  --after /workspace/yeni.conf \
  -o /workspace/diff_sonuc.json
```

### docker run seçenekleri özeti

| Seçenek | Açıklama |
|--------|----------|
| `--rm` | Çalışma bitince konteyneri siler (önerilir). |
| `-v $(pwd):/workspace` | Mevcut dizini bağlar; config ve rapor local dosyalarınızı kullanır. |
| `-v /tmp:/tmp` | `/tmp` dizinini bağlar (isteğe bağlı, host /tmp'e yazmak için). |
| `-c dosya.conf` | Konteyner içindeki config yolu (bağladığınız yolla uyumlu olmalı). |
| `-o /workspace/rapor.html` | Çıktı yolu; mevcut dizine yazmak için `/workspace/` kullanın. |

## Kullanım

FortiCheck tamamen çevrimdışı çalışır. Tek ihtiyaç FortiGate cihazından alınmış yedek konfigürasyon dosyası (`.conf`) veya `show run` çıktısıdır.

### Komutlar

| Komut | Açıklama |
|--------|----------|
| `forticheck analyze -c CONFIG [seçenekler]` | FortiGate config’ini analiz eder; HTML ve/veya JSON rapor üretir. |
| `forticheck` | Yerel web panelini tarayıcıda açar. |
| `forticheck account --name admin` | Yerel hesap oluşturur veya sıfırlar. |
| `forticheck serve` | Web panelini başlatır. |
| `forticheck run-due` | Zamanı gelen raporları üretir. |
| `forticheck manage -c CONFIG` | Çevrimdışı yönetim raporu üretir. |
| `forticheck diff --before ESKİ --after YENİ [-o ÇIKTI]` | İki config’i karşılaştırır; policy ekleme/silme/değişiklikleri JSON olarak yazar. |
| `forticheck import-reports DOSYALAR...` | Mevcut FortiCheck HTML veya JSON raporlarını panele arşivler. |
| `forticheck --help` | Ana yardım. |
| `forticheck analyze --help` | Tüm analyze seçenekleri. |

### Temel analiz

```bash
forticheck analyze -c /path/to/fortigate.conf
```

Varsayılan olarak rapor, mevcut dizinde `{config_dosya_adı}_{tarih}_{saat}.html` adıyla kaydedilir (ör. `fortigate_2025-02-13_143022.html`). Başarılı çalışmalar yerel panel arşivine de yazılır. Bu kopyayı atlamak için `--no-portal`, SQLite dosyasını seçmek için `--db` veya `FORTICHECK_DB` kullanın.

### Analyze seçenekleri (özet)

| Seçenek | Kısa | Açıklama |
|--------|------|----------|
| `--config` | `-c` | FortiGate config dosyası yolu (zorunlu). |
| `--output` | `-o` | Rapor dosya yolu. Varsayılan: `{config_adı}_{YYYY-MM-DD_HHMMSS}.html`. |
| `--format` | `-f` | `html`, `json` veya `both`. Varsayılan: `html`. |
| `--zones-trust` | `-z` | Bölge güven seviyeleri (0–100) içeren YAML dosyası. |
| `--rules` | `-r` | Özel kurallar YAML’ı (forbid_service, require_security_profile). |
| `--min-severity` | | Sadece bu seviye ve üstü bulgular: `info`, `low`, `medium`, `high`, `critical`. |
| `--targets` | `-t` | Çift yönlü erişim analizi için hedef IP/CIDR dosyası. |
| `--only-target` | | Yalnızca `--targets` içindeki adreslerle açıkça eşleşen kuralları analiz eder. |
| `--exceptions` | | Bulgulardan çıkarılacak kabul edilen riskler YAML dosyası. Verilmezse varsa `exceptions.yaml` yüklenir. |
| `--vdom` | | İç içe yedekte tek bir VDOM analiz eder. Varsayılan: `root`. |
| `--remediation` | | Raporun yanına FortiOS CLI düzeltme betiği yazar. |
| `--verbose` | `-v` | Ayrıntılı log. |

### Gelişmiş kullanım örnekleri

```bash
# Belirli bir yola HTML + JSON
forticheck analyze -c fw.conf -o ./raporlar/denetim_sonucu.html -f both

# Hata ayıklama için ayrıntılı log
forticheck analyze -c fw.conf -v

# Özel bölge güven seviyeleri (risk skoru için)
forticheck analyze -c fw.conf --zones-trust guven_seviyeleri.yaml

# Özel güvenlik kuralları
forticheck analyze -c fw.conf --rules custom_rules.yaml

# Sadece medium ve üzeri bulgular
forticheck analyze -c fw.conf --min-severity medium

# Seçilen sunucular için çift yönlü analiz; isteğe bağlı olarak yalnızca bu kurallar
forticheck analyze -c fw.conf --targets targets.example.txt
forticheck analyze -c fw.conf --targets targets.example.txt --only-target

# Kabul edilen riskleri çıkar ve düzeltme betiği yaz
forticheck analyze -c fw.conf --exceptions accepted_risks.example.yaml --remediation

# Çok VDOM yedekte tek VDOM puanla
forticheck analyze -c multi-vdom.conf --vdom branch
```

### Bulguları inceleme

HTML raporundaki **Findings by Category** grafiğinde çubuk uzunluğu bulgu sayısını, renkler önem düzeylerini gösterir. Bir kategori veya önem kartı seçip bulguları kimlik, politika, bölge veya metinle daraltabilirsiniz. **Reset** tarayıcı filtrelerini temizler. Yazdırırken bulgu listesinde yalnızca seçiminize uyan kayıtlar yer alır.

`--min-severity` dışa aktarılan bulguları sınırlar. Cihaz ve CIS puanları ile yönetici özetindeki sayılar tüm değerlendirmeye aittir. JSON çıktısında `finding_summary.unfiltered_counts` tüm bulguları, `severity_counts` ve `categories` ise dışa aktarılan bulguları özetler.

### Politika değişikliklerini karşılaştırma

```bash
forticheck diff --before eski.conf --after yeni.conf -o fark.json
```

`diff` politikaları VDOM ve politika kimliğine göre eşleştirir. Ad, açıklama, zamanlama, adres hariç tutma, profil atamaları ve çözümlenmiş adres veya servis içeriklerindeki değişiklikleri de gösterir. `relative_position`, iki dosyada da bulunan politikalar arasındaki sırayı 1’den başlayarak verir. Araya tek bir politika eklemek diğerlerini değişmiş göstermez. Nesne adı aynı kalsa da çözülen ağ veya port değişirse politika değişmiş sayılır.

### Özel Bölge Güvenlik Seviyeleri (`guven_seviyeleri.yaml`)

Bölgelerinizin güven seviyesini (0-100) tanımlayarak analiz doğruluğunu artırabilirsiniz:

```yaml
zones:
  internet: 0
  dmz: 30
  misafir: 10
  lan: 90
  sunucular: 100
```

## Rapor Örneği

Oluşturulan HTML rapor şunları içerir:
- **Yönetici Özeti:** Risk skoru, kritik bulgu sayısı ve uyumluluk özeti.
- **Saldırı Yolu Görselleştirme:** Saldırganın ağ içinde nasıl hareket ettiğinin görsel haritası.
- **Detaylı Bulgular:** Her sorun için aksiyon alınabilir düzeltme önerileri.
- **VPN & Kullanıcı Denetimi:** Uzaktan erişim güvenliği için özel bölümler.

Açık temalı rapor, grafikler ve gezinme menüsüyle birlikte tek bir HTML dosyasında çevrimdışı çalışır. Halka grafiğin bir dilimini seçerek ilgili bulgulara gidebilirsiniz. **Print report** düğmesi tarayıcının yazdırma ve PDF kaydetme seçeneklerini açar. İndirilen PDF, aynı HTML raporundan yazdırılır; bölümler, bulgular ve teknik ayrıntılar HTML ile aynıdır.

![FortiCheck Rapor Özeti](img/sample.png)

| Filtrelenmiş bulgular | Bölge Erişim Matrisi | CIS Uyumluluk |
|------------------------------|----------------------|---------------|
| ![Rapor Örneği](img/sample2.png) | ![Bölge Haritası](img/zone.png) | ![CIS Benchmark](img/cis.png) |

![Ağ Arayüzleri](img/interface.png)

## Mimari

FortiCheck analiz sürecini 8 katmanda gerçekleştirir:
1.  **Ayrıştırma (Parsing):** Ham konfigürasyonu soyut sözdizimi ağacına (AST) dönüştürür.
2.  **Normalizasyon:** Üreticiden bağımsız bir kurallı (canonical) model oluşturur.
3.  **Topoloji Modelleme:** Arayüz, rota ve bölgeleri bir ağ grafiği olarak modeller.
4.  **Mantık Analizi:** Politika kümelerinin matematiksel analizi (kesişim/altküme).
5.  **Erişim Yüzeyi:** Bölgeden bölgeye erişilebilirlik analizi.
6.  **Simülasyon:** BFS/DFS tabanlı saldırı yolu keşfi.
7.  **Puanlama:** Çok faktörlü risk hesaplaması.
8.  **Raporlama:** Jinja2 tabanlı HTML rapor oluşturma.

## Geliştirme

```bash
make install-dev    # Geliştirme bağımlılıklarıyla kurulum
make test           # Testleri çalıştır
make lint           # Ruff ile lint
make typecheck      # mypy ile tip kontrolü
make clean          # Build artefaktlarını ve cache'leri temizle (.pytest_cache, .ruff_cache vb.)
```

## Katkıda Bulunma

Katkılarınızı memnuniyetle karşılıyoruz! Lütfen [GitHub](https://github.com/cumakurt/forticheck) üzerinden Pull Request göndermekten çekinmeyin.

## Geliştirici

- **Ad:** Cuma KURT
- **E-posta:** [cumakurt@gmail.com](mailto:cumakurt@gmail.com)
- **LinkedIn:** [linkedin.com/in/cuma-kurt-34414917](https://www.linkedin.com/in/cuma-kurt-34414917/)

## Lisans

Bu proje GNU Genel Kamu Lisansı v3.0 (GPL-3.0-or-later) ile lisanslanmıştır. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.
