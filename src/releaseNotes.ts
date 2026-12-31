export interface ReleaseHighlight {
  tr: string[];
  en: string[];
}

export const RELEASE_HIGHLIGHTS: Record<string, ReleaseHighlight> = {
  "0.8.2": {
    tr: [
      "Sıfır Paket Sıra Bozulması (Katı FIFO TX) & Bellek Sayfa Hatası Koruması: Giden Wintun paketlerinin boyuta göre yeniden sıralanarak aynı ENet oyun akışı ve IPv4 parçalarını bozması (TickIndexRollback / PacketLoss) tamamen kaldırıldı; arka planda bellek temizliği artık yalnızca msedgewebview2.exe alt süreçlerini kırpar ve slipstream.exe'nin 4MB Wintun halkalarını RAM'de tutar.",
      "Çekirdek Gerçek Zamanlı Öncelik (KernelPrio 26) & Kilitsiz Hızlı Yol: WireGuard send_to() çağrıları slot.tunn kilidi dışında çalışır; TX/RX/Pacer iş parçacıkları MMCSS Games + AVRT_PRIORITY_CRITICAL (KernelPrio 26) ile korunur, InboundBurstAbsorber sıfır kuyrukta kilitsiz atomik hızlı yola geçti ve NatTable yarı kapasite altında BTreeMap yükünü atlar.",
      "TCP ACK Yükleme Fırtınası Kaldırıldı & Canlı pacer.sys QoS: Oyun modunda arka plan indirmeleri sırasında 20-29 Mbps ACK yükleme fırtınası yaratan global TcpAckFrequency=1 kaldırılıp temizlendi; SmartLag kendi süreci için ActiveStore NetQosPolicy (DSCP CS4) + Tcpip\\QoS Do not use NLA=1 ile anında çalışır.",
      "Anti-Cheat Güvenli Süreç İzleyici & Gelişmiş Kara Kutu v3.1: ProcessTracker OpenProcess yerine salt-okunur NtQuerySystemInformation(5) kullanır; ETW artık Win11 IPv4 TCP indirmelerini ve IPv6 trafiğini 4x sahte sıçrama olmadan ölçer, sıcak yedek 90sn canlı tutma ve otomatik yenileme ile asla düşmez, manuel Ctrl+F9 kayıtları tam 30sn (300 dilim) saklar."
    ],
    en: [
      "Zero Intra-Flow Packet Reordering (Strict FIFO TX) & Resident Buffer Protection: Removed size-based outbound packet reordering that disrupted ENet unreliable-sequenced flows and IPv4 fragment chains, and stopped working-set trimming from evicting slipstream.exe's Wintun rings, ChaCha20 keys, and NatTable (now trims child msedgewebview2.exe only).",
      "KernelPrio 26 Realtime Data Plane & Lock-Free Hot Path: Dropped slot.tunn mutex before UDP send_to() syscalls, elevated TX/RX/Pacer threads to MMCSS Games + AVRT_PRIORITY_CRITICAL (KernelPrio 26), added lock-free atomic fast-path in InboundBurstAbsorber, and bypassed BTreeMap LRU churn in NatTable below 50% capacity.",
      "Eliminated Global TCP ACK Upload Storms & Live ActiveStore QoS: Removed global TcpAckFrequency=1 from Gaming Mode (cleaning existing overrides) to stop 20-29 Mbps TCP ACK upload storms during downloads, and activated immediate pacer.sys DSCP CS4 via ActiveStore New-NetQosPolicy + Tcpip\\QoS Do not use NLA=1.",
      "Anti-Cheat Safe Process Tracker & Hardened Blackbox v3.1: Replaced OpenProcess in ProcessTracker with read-only NtQuerySystemInformation(5) and lock-free bitset lookups; fixed Win11 IPv4 TCP RX & IPv6 ETW attribution with double-buffered sliding windows, added 90s warm-standby keepalive + async replenishment, and preserved full 30s (300 buckets) on manual Ctrl+F9 captures."
    ]
  },
  "0.8.1": {
    tr: [
      "TR-VPS Özel Sahte Failover Düzeltmesi: Ping yanıtını engelleyen oyun sunucularında (ör. Roblox) Kara Kutu'nun yanlışlıkla TR-VPS Özel omurgasını düşürüp Cloudflare IST'ye atması kökten giderildi; artık her failover öncesi 1.1.1.1 üzerinden gerçek omurga canlılığı doğrulanır.",
      "Otomatik TR-VPS Geri Dönüşü: Geçici bir kopmada yedek düğüme geçilse bile, maç bittiğinde TR-VPS Özel omurgası otomatik olarak geri yüklenir."
    ],
    en: [
      "Fixed False TR-VPS Failover on ICMP-Blocked Game Servers: Prevented ICMP-blocking game servers (e.g. Roblox) from triggering false failovers from dedicated TR-VPS Özel onto shared Cloudflare IST by verifying real tunnel liveness against 1.1.1.1 before any failover.",
      "Automatic TR-VPS Self-Recovery: If a temporary outage ever promotes standby, SmartLag automatically restores TR-VPS Özel once idle."
    ]
  },
  "0.8.0": {
    tr: [
      "Özel TR-VPS Oyun Omurgası Önceliği & Sıfır Ping Artışı Garantisi: SmartLag artık paylaşımlı genel düğümler yerine özel tek-kullanıcılı TR-VPS çekirdek WireGuard (16MB tampon + fq_codel + DSCP CS4) omurgasına kesin öncelik verir ve tünelin doğrudan bağlantınızdan daha yavaş olduğu hiçbir alt ağı tünele sokmaz.",
      "Arka Plan Yükleme (Ekran Paylaşımı) Kalkanı & Donanım QPC ETW Zamanlayıcı: Eşzamanlı yüksek upload (ör. Discord 15 Mbps yayın) sırasında oyun paketlerinin gecikmesini önleyen Windows Policy QoS (CS4) + QWAVE akış önceliği eklendi; çekirdek ETW izleyicisi 1sn tampon boşaltma sapmasını sıfırlayan donanım QPC zaman damgalarına geçirildi ve maç ortası arka plan ağ yoklamaları susturuldu.",
      "Tüm Oyunlar İçin Akıllı Dinamik EU Hızlandırma: ABD/uzak bölge alt ağları katalogdan temizlendi; diğer çok oyunculu oyunlarda (Roblox, CS2, Dota 2, Valorant, Fortnite vb.) yalnızca gerçek ping düşüşü (>= 4ms) sağlayan EU sunucuları hızlandırılır ve aktif maç akışları %100 sabitlenir.",
      "Yenilenen Deterministik İSS & Strateji Bulucu + Sabit Üst Arayüz: Otomatik ASN tabanlı İSS algılama, ön-çözümlenmiş sıfır-önyargılı DNS, RAM içi anlık strateji geçişi ve 3 turlu çapraz turnuva ölçümü ile her çalıştırmada kesin en hızlı strateji bulunur; test sırasında üst sekme ve başlık çubuğunun kaybolması sorunu kökten giderildi."
    ],
    en: [
      "Dedicated TR-VPS Backbone Priority & Zero-Ping-Regression Guarantee: SmartLag now prioritizes the single-tenant TR-VPS kernel WireGuard backbone (16MB buffers + fq_codel + DSCP CS4) over shared consumer POPs and strictly stays Direct whenever direct ISP ping is already equal or faster.",
      "Upload Bufferbloat Shield & Hardware QPC ETW Timestamps: Added own-process Windows Policy QoS (CS4) + QWAVE socket flow priority to protect game packets during heavy background uploads (e.g. 15 Mbps Discord screen share), switched Kernel ETW packet timing to hardware QPC ticks, and silenced mid-match background probes.",
      "Smart Dynamic EU Multi-Game Routing: Removed non-EU subnets and enforced a strict >= 4ms real ping-gain threshold with live ETW UDP Flow Pinning across Roblox, CS2, Dota 2, and all multiplayer games.",
      "Deterministic 3-Round ISP & Strategy Auto-Finder + Pinned Top UI: Added automatic ASN ISP detection, pre-resolved zero-bias DoH warmup, <1µs in-RAM strategy swapping, and 3-round interleaved TTFB benchmarking, while permanently pinning the top navigation bar so it never scrolls out of view."
    ]
  },
  "0.7.0": {
    tr: [
      "E-0101 / EOS Ses & Oyun CDN Koruması: SmartLag Wintun adaptör önceliği yüksek metrik (500) ve sıçramasız yapılandırmayla yenilendi; artık Windows, Unity HttpClient ve Epic Online Services (EOS ses odası) hiçbir zaman sanal arayüzü tercih etmiyor. Ayrıca ROB RUN, Kefir, CacheFly, GCore, DigitalOcean ve EOS alan adları ile çevrimiçi oyun süreçleri DPI desync'e karşı kesin korumaya alındı ve WinDivert yeniden enjeksiyon hata kurtarması eklendi.",
      "Tüm EU Oyun Sunucularında Tam Takılma Kalkanı: Daha önce doğrudan hat ile 0-3ms fark olan aktif savaş sunucularını (ör. 178.107.15.0/24) dışarıda bırakan dar eşik düzeltildi; artık tüm sağlıklı EU-0 oyun alt ağları TR-VPS özel WireGuard + 16MB Mikro-Burst Emici koruması altına girer.",
      "6 Katmanlı Çekirdek Kara Kutu v3.0 (Kernel ETW + Modem + İSS + TR-VPS Çapraz Doğrulama): Sürücüsüz ve %100 anti-cheat güvenli Microsoft-Windows-Kernel-Network ETW ile hem tünel hem doğrudan oyun paketleri izlenir; ev modemi (192.168.x.1), İSS ilk atlama (TTL 2-5), ağ kartı hız/kayıp sayaçları, arka plan bant genişliği/CPU tüketicileri, Slipstream DPI/DNS durumu ve TR-VPS sunucu tarafı çapraz ping doğrulaması tek raporda otomatik gönderilir."
    ],
    en: [
      "E-0101 / EOS Voice & Game CDN Hardening: Reconfigured SmartLag Wintun adapter to high metric (500) with idempotent no-flap binding so Windows, Unity HttpClient, and EOS WebRTC voice never prefer the virtual adapter. Added hard DPI protection for ROB RUN, Kefir, game CDNs, EOS/EAC domains, and online game executables, plus WinDivert reinjection error recovery.",
      "Full EU Battle-Subnet Protection: Fixed the overly strict tunnel ping threshold that left close-ping EU battle subnets (e.g. 178.107.15.0/24) unprotected on Direct ISP; all healthy EU-0 game subnets now benefit from TR-VPS WireGuard peering and the 16MB Micro-Burst Shock Absorber.",
      "6-Layer Kernel Blackbox v3.0 (Kernel ETW + Modem + ISP + TR-VPS Cross-Probe): Zero-driver, anti-cheat-safe Windows Kernel Network ETW captures both tunnel and direct game flows alongside Modem Gateway RTT, First Public ISP Hop, NIC hardware counters, top CPU/bandwidth hogs, Slipstream DPI/DNS state, and automatic TR-VPS server-side cross-ping verification."
    ]
  },
  "0.6.0": {
    tr: [
      "Akıllı Oyun & Ping Kalkanı (SmartLag — Ayarlar > Gelişmiş & Performans): Varsayılan kapalı gelen, anti-cheat güvenli (EAC, Vanguard, BattlEye, VAC ile sıfır ban riski), çift omurgalı (TR-VPS Özel + Cloudflare İstanbul) ping düşürücü, 16MB mikro-burst takılma emici ve 'Sadece ROB RUN'da Çalış' / 'Sadece EU Sunucu' modları eklendi.",
      "100ms Kara Kutu (Blackbox) Takılma Takipçisi: Oyun içi takılmaları milisaniye hassasiyetle analiz edip kök nedeni (İSS/Modem vs Omurga vs Yerel PC vs Oyun Sunucusu) otomatik tespit eder; Ctrl+F9 veya tek tıkla anlık iz kaydı alır.",
      "Sıfırdan Yenilenen Platform & Oyun Ekleme Arayüzü: Pencere değiştirince küçülme/gizlenme hatası tamamen giderildi; anında otomatik tarama, pencere kapanmadan çoklu ekleme/kaldırma ve düzenlenebilir alan adı önizlemesi eklendi.",
      "Daha Kompakt ve Keskin Arayüz: Yatay kompakt güç kartı, tek satır ping şeridi, birleştirilmiş arama/filtre çubuğu ve varsayılan kapalı ses efekti ile çok daha akıcı kullanım."
    ],
    en: [
      "SmartLag Game Ping & Stutter Shield (Settings > Advanced & Performance): Off by default, 100% anti-cheat safe (zero ban risk with EAC, Vanguard, BattlEye, VAC), featuring dual-backbone Istanbul routing, 16MB micro-burst absorber, 'ROB RUN Only' auto-standby mode, and EU-0 server lock.",
      "100ms Stutter Blackbox Flight Recorder: Automatically pinpoints root cause (ISP/Modem vs Backbone vs Local PC vs Game Server) with OS-native Ctrl+F9 instant capture.",
      "Rebuilt Zero-Bug Add Platform / Game Studio: Fixed window shrinking and auto-hide on focus switch; added instant auto-scan, multi-add without closing, and editable domain preview.",
      "Compact & Refined UI: Streamlined horizontal hero bar, unified filter toolbar, tighter density, and sound effects off by default."
    ]
  },
  "0.5.7": {
    tr: [
      "Kesintisiz Hibrit Motor (Anti-Cheat ve Antivirüs Koruması): EasyAntiCheat / Vanguard gibi oyun korumaları WinDivert ağ katmanını kilitlediğinde veya üçüncü parti güvenlik yazılımı sürücüyü engellediğinde, Slipstream artık otomatik olarak dahili kullanıcı modu TLS-parçalama + DoH motoruna geçerek bağlantıyı kesintisiz sürdürür.",
      "Sadece Seçili Alan Adlarına Yönlendirme (PAC): Yedek motor aktifken yalnızca aktif listedeki servisler (Discord, Roblox, Gofile ve eklediğiniz alan adları) yerel aktarıcıdan geçer; oyunlar ve diğer tüm siteler doğrudan (DIRECT) tam hızda çalışır."
    ],
    en: [
      "Seamless Hybrid Engine (Anti-Cheat & Antivirus Resilience): Whenever kernel anti-cheats (EasyAntiCheat / Vanguard) lock the WinDivert WFP layer or security software restricts the driver, Slipstream automatically switches to its built-in pure user-mode TLS-fragmentation + DoH engine with zero downtime.",
      "Hostlist-Only PAC Routing: While the fallback engine is active, only active hostlist domains traverse the local relay; games and all unrelated websites stay DIRECT at native speed."
    ]
  },
  "0.5.6": {
    tr: [
      "Antivirüs / Windows Defender Yanlış Pozitif Düzeltmesi: Artık kullanılmayan eski winws.exe ve cygwin1.dll bileşenleri ile gömülü ikili çıkarma mekanizması uygulamadan ve kurulum paketinden tamamen kaldırıldı.",
      "Temiz Güncelleme ve Başlatma Altyapısı: Güncelleme ve kısayol işlemlerindeki arka plan PowerShell/VBScript betikleri kaldırılarak doğrudan yerel NSIS kurulum mekanizmasına geçildi.",
      "Daha Küçük ve Temiz Kurulum Paketi: Kurulum dosyası boyutu ciddi oranda küçültüldü; yalnızca resmi imzalı WinDivert sürücü bileşenleri paketlenmektedir.",
      "Şeffaf Güvenlik Ayarı Yönlendirmesi: Güvenlik yazılımı kontrolü artık sistem politikasına müdahale etmek yerine doğrudan resmi Windows Güvenliği ekranını açar.",
      "WFP & Anti-Cheat Uyumluluğu: Askıda kalmış WinDivert WFP alt katmanları doğrudan Windows WFP API ile temizlenir; EasyAntiCheat açıkken oluşan geçici filtre kilidinde hata döngüsü yerine oyun kapandığında otomatik başlatma sağlanır."
    ],
    en: [
      "Antivirus / Windows Defender False-Positive Fix: Completely removed legacy unused winws.exe and cygwin1.dll binaries as well as runtime embedded PE extraction from both the app and installer.",
      "Clean Native Updater & Startup: Replaced background PowerShell/VBScript helper scripts with direct native NSIS installer invocation.",
      "Smaller, Cleaner Package: Significantly reduced binary and installer size by bundling only the official signed WinDivert driver components.",
      "Transparent Security Integration: Security settings action now opens the official Windows Security UI directly instead of modifying Defender preferences programmatically.",
      "WFP & Anti-Cheat Resilience: Purges orphaned WinDivert WFP sublayers via native Windows WFP APIs and pauses gracefully when EasyAntiCheat temporarily locks the WFP layer, resuming automatically after the game closes."
    ]
  },
  "0.5.5": {
    tr: [
      "Bağlantı Denetleyici Kararlılık Güncellemesi: Sunuculardan gelen geçici HTTP yanıtlarının (ör. yoğunluk/503) yanlışlıkla bağlantı kopması sanılıp motorun gereksiz yere yeniden başlatılması ve strateji değiştirmesi önlendi.",
      "Bildirim Sesi ve Çift Başlatma Düzeltmesi: Arka plan kontrollerinde tekrarlayan açılma/kapanma sesi ve strateji senkronizasyonu sırasında oluşan çift motor başlatması tamamen giderildi.",
      "Tanı Raporu ve Geri Bildirim İyileştirmesi: Otomatik tanı raporlarına JSON yedek gönderim desteği eklendi; geri bildirimler artık güncel motor loglarını güvenli ve karakter hatasız şekilde ekler.",
      "Çekirdek Sürücü Temizleme İyileştirmesi: Çakışma çözümleme adımı doğrudan Windows SCM API ile sürücüyü güvenle durduracak şekilde güncellendi."
    ],
    en: [
      "Connection Supervisor Stability Fix: Temporary HTTP responses (e.g. 503 rate limits) are no longer mistaken for DPI blocks, preventing unnecessary engine restarts and strategy rotations.",
      "Sound & Double-Start Fix: Eliminated repeated connect/disconnect tones during background checks and prevented duplicate restarts when syncing strategies.",
      "Diagnostics & Feedback Reliability: Added automatic JSON fallback for diagnostic report uploads and updated feedback logs to safely attach current engine logs with UTF-8 boundary safety.",
      "Kernel Driver Cleanup Polish: Conflict resolution now stops WinDivert cleanly via the native Windows SCM API."
    ]
  },
  "0.5.4": {
    tr: [
      "İlgisiz Trafiğe Sıfır Etki: Paket yakalama yalnızca TLS ClientHello ve HTTP isteklerine daraltıldı; eklenmemiş siteler ve uygulamalar tam hızda, hiç müdahale edilmeden çalışır.",
      "Genel UDP 443 (QUIC) engeli ve sistem genelinde DNS değiştirme kaldırıldı; internet yavaşlaması ve bazı sayfaların yüklenmemesi sorunları giderildi.",
      "Tarayıcılar artık tüm siteleri değil yalnızca engelli/eklenen alan adlarını işler; DNS kalkanı sadece sahte (zehirli) yanıtları düzeltir.",
      "Kendini Onaran Motor: Motor bileşenleri sürekli izlenir; takılma, çökme veya bağlantı kaybında kademeli otomatik onarım (yeniden başlat, sürücü sıfırla, strateji değiştir) devreye girer.",
      "Kilitlenme Koruması: Tüm sistem komutları ve iş parçacığı kapatmaları zaman aşımıyla sınırlandı; bozuk kilitler ve paket işleme hataları artık motoru durdurmaz.",
      "Otomatik Tanı Raporu: Ciddi hatalarda kişisel bilgi içermeyen tanı logu geliştiriciye gönderilir (Ayarlar'dan kapatılabilir) ve 'Logları Şimdi Gönder' düğmesi eklendi."
    ],
    en: [
      "Zero Impact on Unrelated Traffic: Packet capture is narrowed to TLS ClientHello and HTTP requests only; sites and apps that are not added run at full speed, untouched.",
      "Removed the global UDP 443 (QUIC) block and system-wide DNS rewriting; fixes internet slowdowns and pages that failed to load.",
      "Browsers now process only blocked/added domains instead of every site; the DNS shield only fixes forged (poisoned) answers.",
      "Self-Healing Engine: Engine components are continuously monitored; on stalls, crashes or lost connectivity a staged automatic repair kicks in (restart, driver reset, strategy rotation).",
      "Lock-up Protection: All system commands and thread shutdowns are time-bounded; poisoned locks and packet-handling errors no longer stop the engine.",
      "Automatic Diagnostics: On serious errors a diagnostic log without personal data is sent to the developer (can be disabled in Settings), plus a 'Send logs now' button."
    ]
  },
  "0.5.3": {
    tr: [
      "Çekirdek Seviyesinde DNS Zehirlenmesi Kalkanı: İSS kaynaklı sahte IPv4 ve IPv6 DNS yanıtları paket katmanında tespit edilip gerçek adresle değiştirilir; DNS ayarı kapalıyken bile ek bir özellik gerekmeden çalışır.",
      "Tek Birleşik DPI Motoru: Çift WinDivert yakalama çakışması kaldırıldı; hostlist, eklenen uygulamalar/tarayıcılar ve dinamik olarak tespit edilen engelli alan adları tek motorda işlenir.",
      "Evrensel Strateji: Daha geniş sunucu uyumluluğu için varsayılan strateji TTL tabanlı sahte paket + bölme olarak güncellendi.",
      "Tarayıcı Ekleme Düzeltmesi: Brave, Chrome, Edge ve diğer tarayıcılar artık yanlışlıkla 'Eklendi' görünmüyor; silinen uygulamaların artıkları otomatik temizlenir.",
      "Hızlı Paralel Hosts Çözümleme: Eklenen platformların alan adları paralel çözülerek başlangıç gecikmesi ortadan kaldırıldı."
    ],
    en: [
      "Kernel-Level DNS Poisoning Shield: ISP-forged IPv4 and IPv6 DNS answers are detected at the packet layer and replaced with real addresses; works even when DNS management is off, no extra feature required.",
      "Single Unified DPI Engine: Removed the dual WinDivert capture conflict; hostlist, added apps/browsers and dynamically detected blocked domains are all handled by one engine.",
      "Universal Strategy: The default strategy is now a TTL-based fake packet + split for broader server compatibility.",
      "Browser Add Fix: Brave, Chrome, Edge and other browsers no longer show as 'Added' by mistake; leftovers of removed apps are cleaned up automatically.",
      "Fast Parallel Hosts Resolution: Domains of added platforms are resolved in parallel, removing startup delay."
    ]
  },
  "0.5.2": {
    tr: [
      "Kernel Seviyesinde WinDivert & WFP Dayanıklılığı (Zero-Touch Self-Healing): 'winws.exe exit code: 10' (FWP_E_IN_USE / 0x8032000A) ve sürücü çakışması hatası kökünden çözüldü.",
      "Windows Service Control Manager (SCM) Kernel Yönetimi: Sürücü durdurma ve başlatma komutları kullanıcı modu yerine doğrudan Windows çekirdek SCM API ve sc.exe ile yönetilerek kilitli WFP alt katmanları (sublayers) ve callout nesneleri tamamen temizlenir.",
      "Otonom Kurtarma ve Sıfır Bildirim Döngüsü: Motor başlatılırken herhangi bir sürücü kilitlenmesi veya arka plan DPI çakışması tespit edildiğinde, sistem kullanıcıya hata penceresi göstermeden WFP durumunu kernel seviyesinde sıfırlar ve motoru kusursuzca başlatır.",
      "Uygulama İçi Özel Temizleme Onay Modalı: Özel domainleri tek tıkla silme işleminde tarayıcı tabanlı window.confirm yerine uygulamanın koyu cam temasına birebir uyumlu yerel modal entegre edildi, pencere odak kaybı ve gizlenme sorunu önlendi."
    ],
    en: [
      "Kernel-Level WinDivert & WFP Resilience (Zero-Touch Self-Healing): Completely eliminated 'winws.exe exit code: 10' (FWP_E_IN_USE / 0x8032000A) and driver port collision issues.",
      "Native Windows Service Control Manager (SCM) Driver Management: Replaced user-mode driver stops with direct kernel SCM APIs and sc.exe, purging stuck WFP sublayers and orphaned callout references cleanly.",
      "Autonomous Error-Free Self-Healing: Startup driver conflicts or zombie locks trigger an immediate kernel-level WFP state flush and seamless retry without ever showing an error popup to the user.",
      "Native In-App Clear-All Confirmation Modal: Upgraded domain deletion confirmation from browser dialogs to a tailored dark-glass modal matching the app aesthetic and preventing focus loss."
    ]
  },
  "0.5.0": {
    tr: [
      "Steam & Akamai CDN Uyumluluk Düzeltmesi: Steam mağaza ve topluluk sayfalarında yaşanan yüklenememe, beyaz ekran ve eksik arayüz (CSS/görsel) sorunu giderildi.",
      "Kesin Hedefli Paket İzolasyonu (Targeted Desync): WinWS paket desync işlemi yalnızca kullanıcının seçtiği veya eklediği alan adlarına uygulanır; genel internet trafiğine, bankacılık ve oyun servislerine asla müdahale edilmez.",
      "Tek Tıkla Özel Domainleri Temizleme Butonu: Özel domain ekleme bölümüne eklenen tüm domainleri tek tuşla silebilen 'Tümünü Temizle' butonu ve onay mekanizması eklendi.",
      "Dinamik DoH ile DNS Zehirlemesi Koruması: Eklenen özel alan adları ve platformlar için gerçek IP'ler Cloudflare DoH ile anında çözülüp hosts seviyesinde İSS zehirlemesinden (BTK uyarısı) arındırılır.",
      "Canlı Süreç ve Oyun Algılayıcı (Watchdog): Arka planda çalışan oyun ve uygulamaları dinamik algılayıp arayüzde anında 'Canlı' rozetiyle gösteren nöbetçi döngü eklendi.",
      "Tam Sessiz Başlangıç (Stealth Startup): 'Başlangıçta Tepsiye Gizlen' aktifken açılışta ekranda hiçbir pencere veya bildirim gösterilmeden doğrudan tepsiye yerleşmesi sağlandı."
    ],
    en: [
      "Steam & Akamai CDN Compatibility Fix: Resolved loading stalls, blank white screens, and broken CSS/images on Steam web pages; unblocked services pass through at native line speed.",
      "Strict Targeted Packet Isolation: WinWS packet desync is strictly scoped to user-selected or custom-added domains; normal internet traffic, banking, and gaming services are never touched.",
      "One-Click Clear All Custom Domains: Added a 'Clear All' button with confirmation to delete all custom domains with a single click.",
      "Dynamic DoH DNS Poisoning Immunity: Custom domains are resolved via Cloudflare DoH and injected at the hosts level to defeat ISP DNS poisoning and ministry block warnings.",
      "Real-Time Process Watchdog: Added a background watchdog dynamically detecting running games/apps with live UI status badges.",
      "Zero-Popup Stealth Startup: Completely silent tray launch without on-screen windows or notifications when 'Start Minimized to Tray' is enabled."
    ]
  },
  "0.3.8": {
    tr: [
      "Güncelleme Sistemi Doğrulama ve Kararlılık: Canlı güncelleme akışı, indirme motoru ve NSIS kurulum süreçleri tamamen doğrulandı.",
      "Anlık Senkronizasyon İyileştirmesi: Uygulama açıkken gelen yeni sürüm bildirimleri ve arayüz tepkiselliği güçlendirildi."
    ],
    en: [
      "Update Engine Verification & Reliability: Validated the end-to-end update flow, download handling, and NSIS installation process.",
      "Real-time Notification Polish: Enhanced update banner responsiveness and live status handling."
    ]
  },
  "0.3.7": {
    tr: [
      "Güncelleme Motoru ve Otomatik İndirme Düzeltmesi: Windows sistem ve oyun servislerinin (GamingServices vb.) oyun olarak algılanıp güncellemeleri engellemesi sorunu giderildi.",
      "Güncelleme Bildirim Çubuğu Yenilendi: Kafa karıştıran 'OTOMATİK' yazısı yerine durum bazlı 'GÜNCELLENİYOR' ve doğrudan tıklanabilir 'Şimdi Güncelle' butonu getirildi.",
      "Anlık İlerleme Durumu: Güncelleme indirilirken ve kurulurken arayüzde canlı 'Güncelleniyor...' animasyonu ve durum senkronizasyonu eklendi.",
      "Kurulum Mutex Güvenliği: Güncelleme kurulurken Slipstream tekil örnek kilidi (mutex) otomatik bırakılarak kurulum kilitlenmeleri önlendi."
    ],
    en: [
      "Update Engine & Auto-Download Fix: Fixed Windows system services (e.g. GamingServices) falsely detected as running games which blocked updates.",
      "Revamped Update Banner: Replaced static 'AUTOMATIC' tag with stateful 'UPDATING' badge and interactive 'Update Now' button.",
      "Live Progress Synchronization: Real-time 'Updating...' pulse animations and status synchronization during downloads and installations.",
      "Installer Mutex Safety: App single-instance mutex is released before launching installer to prevent file locking."
    ]
  },
  "0.3.6": {
    tr: [
      "Başlangıçta Tepsiye Gizlenme İyileştirmesi: 'Başlangıçta Tepsiye Gizlen' seçeneği açıkken Windows açılışında pencerenin ekranda belirme sorunu kesin olarak giderildi.",
      "Tek Örnek (Single-Instance) Uyanma İzolasyonu: Windows başlangıcında eşzamanlı tetiklenen arka plan işlemlerinin ana pencereyi ekrana çağırması önlendi.",
      "Discord Otomatik İyileştirme & Watchdog: Askıda kalan veya takılı kalan Discord oturumlarını otomatik algılama ve arka planda onarma mekanizması eklendi.",
      "Sistem Tepsisi Doğrudan Discord Onarımı: Sistem tepsisi menüsüne 'Discord'u Onar ve Yeniden Başlat' seçeneği eklendi."
    ],
    en: [
      "Startup Tray Minimization Fix: Resolved issue where the window briefly appeared on screen during Windows boot when 'Start Minimized to Tray' was enabled.",
      "Single-Instance Wakeup Isolation: Prevented duplicate background autostart processes from triggering the wakeup event and opening the window.",
      "Discord Watchdog & Self-Healing: Added automatic detection and recovery for stalled Discord sessions (e.g. INVALID_SESSION loops).",
      "Direct Discord Repair Tray Option: Added 'Repair and Restart Discord' directly into the system tray context menu."
    ]
  },
  "0.3.5": {
    tr: [
      "Pencere Kontrolleri İzolasyonu: Güncelleme bildirimi veya pencereler açıkken çizgi (-) ve çarpı (X) tuşlarının kilitlenmesi kesin olarak önlendi.",
      "Güncelleme İndirme İyileştirmesi: 'Şimdi Güncelle' butonuna basıldığında indirme tetikleme güvenliği ve geri bildirim sistemi güçlendirildi.",
      "İşlem Kilidi Güvenliği: Arka plan güncellemesi başlatılmadan önce uygulama süreç kilidi (mutex) otomatik serbest bırakılarak kesintisiz kurulum sağlandı.",
      "Çift Katmanlı Kapatma Fallback'i: Uygulama kapatma ve gizleme mekanizması bağımsız sistem çağrılarıyla desteklendi."
    ],
    en: [
      "Window Control Isolation: Fixed minimize (-) and close (X) buttons getting unresponsive during update prompts.",
      "Reliable Update Triggering: Hardened 'Update Now' action with automatic fallback fetching and instant visual feedback.",
      "Mutex Release on Update: Single-instance mutex is released prior to running NSIS installer for 100% reliable execution.",
      "Dual Layer Close Fallback: App close and hide logic backed by direct window handles."
    ]
  },
  "0.3.4": {
    tr: [
      "Discord QR Kod ile Giriş Desteği: remote-auth-gateway.discord.gg ve latency.discord.media alan adları eklenerek QR kodun yüklenmeme ve bağlantı kopma sorunu giderildi.",
      "DNS Zehirleme Baypası: QR kod gateway adresi temiz Cloudflare Anycast IP havuzuna eklendi.",
      "Kararlılık ve Ses İyileştirmesi: Discord ses ve ağ gecikme sunucuları desync filtre kapsamına alındı."
    ],
    en: [
      "Discord QR Code Login Support: Added remote-auth-gateway.discord.gg and latency.discord.media to resolve stuck QR login.",
      "DNS Poisoning Bypass: Added clean Cloudflare Anycast IP mapping for remote auth gateway.",
      "Stability Improvements: Enhanced latency and audio telemetry bypass rules."
    ]
  },
  "0.3.3": {
    tr: [
      "Sessiz Arka Plan Güncellemesi: Oyun veya uygulamalar açıkken arka planda modal engeli olmadan kesintisiz güncelleme desteği.",
      "Gömülü Sürüm Senkronizasyonu: Motor ve arayüz sürüm tanımları tam uyumlu hale getirildi.",
      "Steam & Oyun Bant Genişliği Koruması: Oyun ve indirme trafiği DPI kapsamı dışında tutularak maksimum indirme hızı sağlandı.",
      "Hızlı Kapanma: Kapatma esnasında tepsi simgesi ve arayüz anında gizlenerek sistem kilitlenmeleri önlendi."
    ],
    en: [
      "Silent Background Update: Seamless background updates without modal blocking even while playing games.",
      "Embedded Version Sync: Unified engine and UI version declarations.",
      "Steam & Game Bandwidth Protection: Gaming and download CDN traffic remain completely unthrottled.",
      "Fast Exit: Window and tray icon vanish instantly upon shutdown to prevent hanging."
    ]
  },
  "0.3.2": {
    tr: [
      "Sistem Tepsisi (Tray) & Gizli Bölme Entegrasyonu: Görev çubuğu bildirim alanında simgenin görünmeme veya kaybolma sorunu giderildi; simge doğrudan işletim sistemi kaynaklarından kaydedilir.",
      "Gelişmiş Başlatma & Görünürlük: Uygulama kısayoldan açıldığında gizli kalma sorunu engellendi; ana pencere sağ altta açılır ve odağı alır. (Yalnızca Windows başlangıcında arka planda başlar).",
      "Tekil Örnek Uyanması (Wakeup): Uygulama arka plandayken kısayola tekrar tıklandığında mevcut oturum anında öne getirilir.",
      "Temiz Kapanma & Zombi Süreç Koruması: Uygulamadan çıkıldığında WinDivert filtre sürücüsü ve winws.exe alt süreçleri anında ve eksiksiz sonlandırılır.",
      "Anında Güncelleme Bildirimi: Yeni güncellemeler GitHub API üzerinden anında algılanır ve masaüstü bildirimleri ile gecikmesiz iletilir."
    ],
    en: [
      "System Tray Integration: Fixed system tray icon not appearing in taskbar notification overflow area; icon is loaded directly from OS binary resources.",
      "Improved Launch & Visibility: Resolved app starting invisible on manual launch; window appears directly at bottom-right. (Starts in tray only on Windows startup).",
      "Single-Instance Wakeup: Clicking shortcut while app is running in tray immediately restores and focuses the window.",
      "Clean Shutdown & Process Safety: Stopping or closing the app cleanly stops WinDivert driver and all winws.exe child processes immediately.",
      "Instant Update Detection: New releases are detected instantly via GitHub API with real-time notifications."
    ]
  },
  "0.3.1": {
    tr: [
      "Tepsiye Küçültme ve Başlık Çubuğu Tıklama İzolasyonu: Başlık çubuğu kontrolleri pencere sürükleme bölgesinden ayrıştırıldı; küçültme butonu pencereyi anında sistem tepsisine gizler.",
      "Gelişmiş Odak Kaybında Otomatik Gizlenme: Hem webview hem de işletim sistemi düzeyinde çift katmanlı odak dinleyicisi ile pencere dışına tıklandığında anında tepsiye gizlenme sağlandı.",
      "Doğrudan Win32 SW_HIDE Entegrasyonu: Pencerenin ekranda asılı kalması işletim sistemi çekirdeği düzeyinde kesin gizleme çağrısıyla engellendi.",
      "Sistem Tepsisi ve Tekil Örnek (Single-Instance) Güvenilirliği: Uygulama tepside çalışırken ikinci kez açıldığında sürecin sonlandırılması önlendi; mevcut pencere güvenle öne getirilir.",
      "Güncelleme Yükleyicisi Sağlamlaştırması: Otomatik güncelleme sırasında süreç kilitlemeleri ve donmalar giderildi."
    ],
    en: [
      "Minimize to Tray & Titlebar Click Isolation: Titlebar controls isolated from window drag regions with WebKit app-region; minimize button reliably hides to system tray.",
      "Robust Auto-Hide on Focus Loss: Dual-layer blur detection (WebView DOM blur & native OS window focus) guarantees instant hiding when clicking outside.",
      "Direct Win32 SW_HIDE Integration: Eliminated hanging window artifacts by enforcing immediate OS-level window concealment.",
      "System Tray & Single-Instance Reliability: Fixed issue where launching a second instance terminated the background tray process; existing instance is safely focused.",
      "Hardened Update Installer: Resolved process locking and freeze conditions during automated updates."
    ]
  },
  "0.3.0": {
    tr: [
      "Canlı Sinyal (SSE Push) Anında Güncelleme Mimarisi: Yeni sürüm çıktığı salise arka planda bekleyen tüm uygulamalara gecikmesiz sinyal gönderilir.",
      "Açılışta Öncelikli Güncelleme: Otomatik güncelleme açıkken uygulama başlatıldığı an yeni sürüm kontrol edilip doğrudan indirilir ve uygulanır.",
      "Koşulsuz Bildirim Garantisi: Otomatik güncelleme açık veya kapalı fark etmeksizin hem açılışta hem de çalışırken bildirim anında masaüstüne fırlar.",
      "Manuel Mod Kontrolü: Otomatik güncelleme kapalıyken anında gelen bildirim veya arayüzdeki 'Şimdi Güncelle' butonuyla tek tıkla güncelleme imkanı.",
      "Arka Planda Sıfır İşlemci Tüketimi: Pasif soket mimarisi sayesinde %0 CPU ve sıfır pil tüketimiyle canlı sinyal dinleme."
    ],
    en: [
      "Live SSE Push Instant Update Architecture: Millisecond update signals dispatched directly to background applications when a release goes live.",
      "Priority Startup Auto-Update: When auto-update is enabled, checks immediately on boot and applies updates seamlessly.",
      "Unconditional Notification Guarantee: Instant desktop tray and UI notifications pop up whether auto-update is enabled or disabled.",
      "Instant Manual Control: One-click update via instant notification or 'Update Now' button when auto-update is off.",
      "Zero CPU Background Footprint: Passive socket listener maintains zero CPU and zero battery drain while waiting for push events."
    ]
  },
  "0.2.9": {
    tr: [
      "Otomatik Strateji Tarama (Autotune) arayüz kayma ve bug sorunu giderildi: Test logları akarken başlık çubuğunun ekran dışına taşması tamamen önlendi.",
      "Anında Güncelleme Bildirimi: Otomatik güncelleme açık veya kapalı fark etmeksizin yeni sürüm çıktığında sistem tepsisi bildirimi anında gösterilir.",
      "Sıfır Arka Plan Kaynak Tüketimi: Sistem tepsisinde gizliyken gereksiz GitHub yoklama döngüleri engellenerek %0 CPU ve sıfır ağ yükü sağlandı.",
      "Pencere koordinat ve kaydırma sınırları donanım ve ekran ölçeklerine karşı sağlamlaştırıldı."
    ],
    en: [
      "Fixed autotune UI shifting bug: Prevented titlebar and top controls from moving off-screen during strategy scans.",
      "Instant Update Notifications: Windows system tray notification is triggered immediately regardless of whether auto-updates is toggled on or off.",
      "Zero Background Resource Consumption: Eliminated polling loops while minimized to tray for 0% CPU and zero network overhead.",
      "Window coordinate and layout clamping hardened across display scaling levels."
    ]
  },
  "0.2.8": {
    tr: [
      "Orijinal kararlı winws.exe motor mimarisi ve WinDivert kütüphanesi tam entegre edildi.",
      "Windows Çekirdek İş Nesnesi (Job Object) ile yetim süreç ve sürücü sızıntıları önlendi.",
      "Tek dosya NSIS kurulum standardı güncellendi."
    ],
    en: [
      "Restored original stable winws.exe engine architecture and WinDivert library.",
      "Windows Kernel Job Object integration to prevent orphaned driver or engine leaks.",
      "Single NSIS Setup installation standard updated."
    ]
  },
  "0.2.7": {
    tr: [
      "Windows Çekirdek İş Nesnesi (Windows Kernel Job Object - KILL_ON_JOB_CLOSE) tam entegrasyonu: winws.exe paket motoru işletim sistemi çekirdeği düzeyinde Slipstream'e bağlandı.",
      "Slipstream kapandığında, çöktüğünde veya Görev Yöneticisinden sonlandırıldığında motor süreçleri anında Windows çekirdeği tarafından otomatik kapatılır.",
      "Açılışta ve kapanışta yetim winws süreçleri ve WinDivert sürücüleri eksiksiz temizleniyor.",
      "Güncelleme açıklamaları ve sürüm yenilikleri penceresi (Release Highlights) çevrimdışı ve güncel sürüm dahil her zaman eksiksiz görüntülenecek şekilde düzeltildi.",
      "Masaüstü kısayolları ve Windows başlangıç kayıt defteri çakışmaları giderildi."
    ],
    en: [
      "Windows Kernel Job Object (KILL_ON_JOB_CLOSE) full integration: winws.exe engine is tied to Slipstream at the OS kernel level.",
      "When Slipstream exits, restarts, crashes, or is killed via Task Manager, engine processes are instantly terminated by Windows kernel.",
      "Orphaned winws processes and WinDivert drivers are automatically swept on startup and shutdown.",
      "Release Highlights modal fixed to reliably display notes even when offline or already up to date.",
      "Desktop shortcuts and Windows startup registry conflicts resolved."
    ]
  },
  "0.2.6": {
    tr: [
      "Windows Çekirdek İş Nesnesi (Windows Kernel Job Object) entegrasyonu sağlandı.",
      "Slipstream kapatıldığında winws.exe paket motorunun arka planda açık kalması engellendi.",
      "Arka plan süreçleri ve WinDivert sürücüsü için süpürücü (sweeper) eklendi.",
      "Kurulum ve kaldırma işlemleri sırasında çalışan motor süreçleri güvenle sonlandırılıyor."
    ],
    en: [
      "Windows Kernel Job Object integration implemented.",
      "Prevented winws.exe packet engine from lingering in the background after Slipstream closes.",
      "Added sweeper for background processes and WinDivert driver.",
      "Installer and uninstaller now safely shut down active engine processes."
    ]
  },
  "0.2.5": {
    tr: [
      "Kullanıcı oyun oynarken arka plan güncellemeleri bekletilir.",
      "Otomatik güncelleme açıkken arka planda sessiz indirme ve kurma desteği.",
      "Uygulama açıldığında güncellenen sürüm bildirimi ve yenilikler paneli."
    ],
    en: [
      "Background updates are paused while games are running.",
      "Silent download and installation in background when auto-update is enabled.",
      "Update success notification and highlights shown on application launch."
    ]
  },
  "0.2.4": {
    tr: [
      "Gelişmiş paket filtreleri ve ağ performans optimizasyonları.",
      "Windows başlangıcında otomatik başlatma geliştirmeleri.",
      "Genişletilmiş çoklu dil desteği."
    ],
    en: [
      "Enhanced packet filters and network performance optimizations.",
      "Autostart on boot improvements.",
      "Extended multi-language support."
    ]
  }
};

export function getReleaseHighlights(version: string, lang: string): string[] {
  const normVer = version.replace(/^v/, "").trim();
  const entry = RELEASE_HIGHLIGHTS[normVer];
  if (entry) {
    return lang === "tr" ? entry.tr : entry.en;
  }
  return lang === "tr"
    ? [
        "Hata düzeltmeleri ve kararlılık geliştirmeleri yapıldı.",
        "Performans optimizasyonları ve çekirdek bağlantı güncellemeleri uygulandı."
      ]
    : [
        "Bug fixes and stability enhancements.",
        "Performance optimizations and core connection updates."
      ];
}
