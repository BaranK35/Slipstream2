export interface ReleaseHighlight {
  tr: string[];
  en: string[];
}

export const RELEASE_HIGHLIGHTS: Record<string, ReleaseHighlight> = {
  "0.9.11": {
    tr: [
      "Evrensel Çoklu-Oyun SmartLag Ping Motoru (TCP-SYN + Bölgesel Bulut Ölçümü): Rocket League, Fortnite, Apex, VALORANT, PUBG, Roblox, Rust, Tarkov ve diğer tüm bulut (AWS/GCP/i3D/OVH/Riot/Valve) oyunlarında ICMP engelli olduğu için rotanın hiç devreye girmemesi kökten çözüldü. Yeni çift-yol TCP-443 SYN ve bölgesel veri merkezi ölçümüyle (AWS Frankfurt/Paris/Milano/Zürih/İrlanda/Stokholm/Londra/İspanya, GCP Avrupa, i3D, OVH, Roblox EU, Valve SDR) TR-VPS'nin gerçekten -4 ile -18 ms daha hızlı olduğu tüm EU oyun kümeleri otomatik hızlandırılır (İstanbul 14ms / Viyana 39ms gibi doğrudan hızlı sunuculara asla dokunulmaz).",
      "Rocket League Sıfır-Kopma Ön-Bağlantı Yönlendirmesi: Rocket League maç rezervasyonu (GameURL) bağlanmadan ~3.3 saniye önce salt-okunur Launch.log'dan algılanır (Anti-Cheat %100 güvenli, sıfır bellek müdahalesi); ilk UDP paketi çıkmadan en hızlı EU rotası kurulur.",
      "Otomatik Öğrenen Kalıcı Oyun Rota Belleği & 50+ Oyun Desteği: Her oyunun hızlı EU sunucu kümeleri 7 günlük yerel belleğe (smart_lag_learned_routes.json) kaydedilerek sonraki maçlarda maç başlamadan hazır olur; oyun açıldığı an anında ön-optimizasyon tetiklenir.",
      "Akıllı Baskın Akış Takibi (ETW): Rocket League'in tek paketlik bölge ping yoklamalarının (örn. 330ms Sidney :15015) aktif sunucu göstergesini bozması ve sahte ping sıçraması alarmı üretmesi düzeltildi; artık gerçek yüksek-PPS maç akışı takip edilir ve ROB RUN dışı oyunlarda eski 'eu-0' etiketi temizlenir."
    ],
    en: [
      "Universal Multi-Game SmartLag Ping Engine (Dual-Path TCP-SYN + Regional Cloud Anchors): Fixes the ICMP-blocked blindness that prevented Rocket League, Fortnite, Apex, VALORANT, PUBG, Roblox, Rust, Tarkov, and other AWS/GCP/i3D/OVH/Riot games from ever routing through the faster backbone. Measures real physical vs in-tunnel RTT via TCP-443 SYN & regional EU anchors (saving -4 to -18 ms across EU clusters while keeping local/faster Direct servers like Istanbul/Vienna untouched).",
      "Zero-Disconnect Pre-Connect Routing for Rocket League: Read-only Launch.log GameURL watcher pre-installs the winning EU route ~3.3s before match connect (100% Anti-Cheat safe, zero memory access) so packet #1 travels over the fastest backbone.",
      "Self-Learning Persistent Game Route Cache & 50+ Games: Persists verified faster EU game clusters per game (smart_lag_learned_routes.json, 7-day TTL) and triggers immediate pre-match optimization the instant any monitored game launches.",
      "Dominant ETW Game Flow Tracking: Prevents 1-packet cross-region matchmaker ping probes (e.g. 330ms Sydney :15015) from hijacking active server display or firing false ping-spike alerts, and clears stale 'eu-0' region labels on non-ROB-RUN games."
    ]
  },
  "0.9.10": {
    tr: [
      "Realtek NIC Akış Kontrolü (*FlowControl=3) & Çekirdek Öncelik Dengesi: v0.9.9'da kapatılan *FlowControl ayarı ROB RUN & Realtek 2.5GbE kararlılığı için otomatik olarak Rx & Tx Etkin (3) konumuna geri alınır (*EEE=0, *InterruptModeration=1 ve *TransmitBuffers=1024 korunarak). Uygulama süreci ABOVE_NORMAL önceliğe çekilerek yardımcı iş parçacıklarının oyunu kesmesi önlenir; yalnızca 4 gerçek zamanlı veri düzlemi iş parçacığı MMCSS (KernelPrio 26) tutar.",
      "CoDel Aralıklı Uyarlanabilir Upload SQM v5 & 4x Daha Az Çekirdek Bellek Baskısı: Sabit 256 KB kuyruk yerine canlı hız sınırına ölçeklenen (~55ms derinlik, 90ms tazelik) ve 35ms aralıklı CoDel erken uyarı mekanizması eklendi (TCP SYN/FIN/RST paketleri asla düşürülmez); arka plan 200+ Mbps ani yüklemelerinde binlerce ardışık kuyruk düşüşü ve yüzlerce TCP yeniden iletimi kökten önlenir. WinDivert (2 MB / 2048 pkt) ve WireGuard soket tamponları (4 MB RX / 2 MB TX) küçültülerek WSAENOBUFS (10055) çekirdek havuz baskısı 4x azaltıldı.",
      "Gerçek Hareket Girdi Algılama & Yükleme Ekranı Koruması: Yükleme ekranındaki 471ms RX boşluğunun 3x FEC'i maç başında kalıcı kilitlemesi düzeltildi. Giden akışta ENet ACK paketleri elenip aktif 112B hareket girdileri ayrı izlenerek gerçek >=62ms geri atmalar yakalanır, dururken oluşan 58-60ms sahte alarmlar ve gelen ACK kaynaklı sahte 14-21ms jitter sıfırlandı (gerçek tel jitter: 0-3ms).",
      "Boşta & Maç İçi %85+ Daha Az CPU Kullanımı: Süreç listesi 1200ms önbelleğe alındı ve tepside gizliyken veya aktif maç sırasında gereksiz periyodik disk + süreç taramaları tamamen durduruldu."
    ],
    en: [
      "Realtek NIC Flow Control (*FlowControl=3) Restore & Balanced Scheduling: Automatically restores *FlowControl to Rx & Tx Enabled (3) for Realtek 2.5GbE + ROB RUN stability (keeping *EEE=0, *InterruptModeration=1, *TransmitBuffers=1024), and lowers overall process class to ABOVE_NORMAL so auxiliary threads never preempt game threads while the 4 data-plane threads retain MMCSS KernelPrio 26.",
      "CoDel-Spaced Adaptive-Depth Upload SQM v5 & 4x Lower Kernel Pool Footprint: Replaces fixed 256 KB tail-drop queueing with bandwidth-scaled (~55ms depth, 90ms max age) 35ms CoDel-spaced AQM and TCP SYN/FIN/RST exemption, eliminating tail-drop storms and hundreds of TCP retransmissions during heavy background upload bursts. Reduces WinDivert (2 MB / 2048 pkts) and WG socket buffers (4 MB RX / 2 MB TX) to relieve WSAENOBUFS (10055) non-paged pool pressure.",
      "Accurate Active-Movement Rollback Telemetry & Loading-Screen Grace Fix: Fixes the loading-screen RX gap leak that locked 3x FEC at match start; filters ENet ACKs from RX jitter (revealing true 0-3ms wire jitter) and tracks active >=90B movement inputs separately with stride confirmation to detect real >=62ms rollbacks without idle 58-60ms false alerts.",
      "85%+ Lower Idle & In-Match Kernel CPU: Adds a 1200ms TTL process snapshot cache and pauses UI process-watchdog disk/kernel scans whenever hidden in the system tray or during active combat."
    ]
  },
  "0.9.9": {
    tr: [
      "Sıfır-CPU Talep-Bazlı CoDel İndirme Kalkanı v4: Normal tarayıcı/video akışlarında (<22 Mbps) indirme WinDivert filtresi tamamen kapalı kalır (%0.00 CPU, sıfır yapay TCP yeniden iletimi). Yalnızca gerçek 22+ Mbps indirme fırtınasında 35ms aralıklı CoDel AQM devreye girer (güvenli taban 12 Mbps), 45 saniye sakinlikte otomatik kapanır ve eski 6 Mbps kilitli profiller (schema v5) temizlenir.",
      "Tek Seferde NIC Donanım Düşük-Gecikme Onarımı (FlowControl + TransmitBuffers + EEE): Aktif ağ kartında IEEE 802.3x Flow Control PAUSE çerçeveleri (*FlowControl=0), küçük TX halka tamponu (*TransmitBuffers→1024) ve enerji uyku modu (*EEE=0) maç öncesi tek geçişte otomatik onarılır — hem ethernet duraksamaları hem WSAENOBUFS (10055) hataları kökten azaltılır.",
      "Hassas Geri Atma Algılama (56ms TX / 68ms RX) & Kademeli 3x FEC Maç-Kilidi: ROB RUN'ın 56ms InputTimeBuffer sınırındaki gerçek takılmalar ve 68ms+ sunucu tick boşlukları artık kaçırılmaz; 5 dakika içinde tekrarlayan geri atmalarda 3x FEC Fırtına Kalkanı otomatik olarak 5 dakikalık kesintisiz Maç-Kilidine geçer.",
      "Ultra Düşük Donanım Tüketimi: Port tablosu yenilemesi 4x (250ms→1000ms), süreç taraması 2x (1sn→2sn) seyrekleştirildi ve VPS'e giden harici TCP yüklemelerinin Upload Kalkanını atlaması kapatıldı."
    ],
    en: [
      "Zero-CPU On-Demand CoDel Download Shield v4: Keeps the inbound download WinDivert handle closed at 0.00% CPU during normal browsing/video (<22 Mbps) with zero artificial TCP retransmissions; engages 35ms CoDel-spaced AQM only on real >=22 Mbps download floods (12 Mbps safe floor), auto-disengages after 45s quiet, and resets legacy 6 Mbps profiles (schema v5).",
      "Single-Pass Pre-Match NIC Hardware Low-Latency Guard: Automatically disables IEEE 802.3x Ethernet PAUSE frames (*FlowControl=0), expands small TX rings (*TransmitBuffers→1024 within driver limits), and disables *EEE in a single pre-match pass without mid-match interrupts.",
      "Precision Rollback Detection (56ms TX / 68ms RX) & Progressive 3x FEC Match-Lock: Captures real rollbacks at ROB RUN's 56ms InputTimeBuffer cliff and >=68ms server tick freezes; escalates repeated rollbacks within 5 min from 90s to a 300s continuous 3x FEC Match-Lock.",
      "Ultra-Low CPU Overhead: Reduced port-table polling 4x (250ms→1000ms), halved process-table sampling (1s→2s), and fixed outbound Upload SQM filter so non-FEC TCP traffic to the relay host cannot bypass upload pacing."
    ]
  },
  "0.9.4": {
    tr: [
      "Otonom Ağ Kartı Interrupt Moderation Koruma & İzleme Sistemi: Başlangıçta, bekleme modunda ve 60 saniyelik periyodik kontrollerde (<0.3ms salt-okunur Win32 kayıt kontrolü) aktif Ethernet/Wi-Fi kartınızın Interrupt Moderation ayarını otomatik denetler; özel Windows tweak paketleri veya sürücü güncellemeleri tarafından kapalı (Disabled) bırakılmışsa oyun içi geri atmayı (rollback) önlemek için anında Etkin (Enabled) yapar (aktif maçı asla bölmeden).",
      "10 Katmanlı Çekirdek & Ağ Anti-Rollback Sistemi (İstemci + TR-VPS v3): Çift yönlü sıralı FEC mikro-resequencer (+3ms / 4.2ms, Win32 Yüksek Çözünürlüklü Zamanlayıcı), 4 akışlı kilitsiz FastNAT (~8ns), aktif maçta sıfır kilit çekişmesi, 8 MB soket tamponu ve saf DSCP CS0 ile ENet geri atma eşiğinin (<56ms) altında pürüzsüz paket akışı.",
      "Oyun-PID Soket Muafiyeti + TCP LSOv2 Alt-Bölümleyici & Otonom Onarım v2: Upload Kalkanı tüm aktif oyun PID soketlerini ve 30 Kefir doğrudan alt ağını 0.0µs ile muaf tutar, 64KB LSOv2 TCP paketlerini <=1500B çerçevelere böler; eski 7 Mbps kilitli profilleri otomatik 18 Mbps'ye sıfırlar ve Ayarlar sekme çubuğu kaydırma çakışmasını giderir."
    ],
    en: [
      "Autonomous NIC Interrupt Moderation Detection & Self-Healing Guard: Continuously verifies hardware Interrupt Moderation on the active NIC (<0.3ms native Win32 check on startup, standby, and every 60s); automatically restores Disabled adapters to Enabled to prevent ROB RUN ENet pacing rollbacks without ever interrupting an active match.",
      "10-Layer Kernel & Network Anti-Rollback Architecture (Client + TR-VPS v3): Bidirectional in-order FEC micro-resequencer (+3ms / 4.2ms, Win32 High-Resolution Waitable Timer), lock-free 4-flow FastNAT (~8ns), zero-contention combat data plane, 8 MB UDP buffers, and clean DSCP CS0.",
      "Game-PID Socket Exemption + TCP LSOv2 Sub-Segmenter & AutoHealer v2: Exempts all active game PID sockets and 30 Kefir direct subnets in 0.0us, splits 64KB LSOv2 TCP super-frames to <=1500B, resets legacy 7 Mbps profiles to 18 Mbps, and fixes Preferences subtab scroll overlap."
    ]
  },
  "0.9.3": {
    tr: [
      "10 Katmanlı Çekirdek & Ağ Anti-Rollback Sistemi (Loot Sonrası Koşma/Zıplama Geri Atma Çözümü): Canlı 100ms telemetri ve ROB RUN ENet netcode analiziyle tespit edilen 56ms InputTimeBufferSize sınırı için 10 bağımsız çekirdek koruması aynı anda devreye alındı.",
      "Çift Yönlü Sıralı FEC Mikro-Resequencer (+3ms / 4.2ms, İstemci + TR-VPS v3): Kayıp paket kurtarıldığında N+1 paketinden sonra gelip ENet tarafından 'eski paket' diye çöpe atılması kökten düzeltildi; her iki uçta da kurtarılan paketler %100 doğru sırayla teslim edilir ve Win32 Yüksek Çözünürlüklü Zamanlayıcı (<0.15ms) kullanılır.",
      "Oyun-PID Soket Muafiyeti + 30 Kefir Alt Ağı Sıfır Gecikme + TCP LSOv2 Alt-Bölümleyici: Upload Kalkanı artık ROB RUN'ın doğrudan envanter/loot (34.34.177.x UDP, 5.188.179.x HTTPS) ve EOS sesli sohbet soketlerini %100 muaf tutar; arka plan uygulamalarının 64KB LSOv2 TCP süper-paketlerini <=1500B çerçevelere bölerek 57-73ms'lik tampon borcu donmalarını sıfırlar.",
      "Kilitsiz FastNAT, Öncelik Terslenmesi Koruması & Cerrahi Otonom Onarım v2: Savaş sırasında tünel içi ICMP yoklamaları susturuldu, 4 akışlı atomik FastNAT (~8ns) eklendi, 7 Mbps'ye kilitlenen eski profil otomatik 18 Mbps'ye sıfırlandı, IFEO ABOVE_NORMAL oyun CPU önceliği (Anti-Cheat güvenli), TcpAckFrequency=1 (40ms gecikmeli ACK iptali), USO=disabled ve Ayarlar sekme çubuğu kaydırma çakışması düzeltmesi eklendi."
    ],
    en: [
      "10-Layer Kernel & Network Anti-Rollback Architecture (Post-Loot Sprint/Jump Rollback Fix): Deployed 10 orthogonal kernel & data-plane protections tailored to ROB RUN's 56ms InputTimeBufferSize ENet netcode cliff.",
      "Bidirectional In-Order FEC Micro-Resequencer (+3ms / 4.2ms, Client + TR-VPS Relay v3): Eliminates out-of-order FEC delivery where ENet unreliable-sequenced channels discarded recovered packets arriving after N+1, backed by Win32 High-Resolution Waitable Timers (<0.15ms) and Linux timerfd.",
      "100% Game-PID Socket Bitset Exemption + 30 Kefir Direct Subnets + TCP LSOv2 Sub-Segmenter: Exempts all ROB RUN direct inventory/account UDP, HTTPS, and EOS voice sockets in 0.0us, and sub-segments 64KB Windows LSOv2 background TCP super-frames into <=1500B frames to eliminate 57-73ms token-bucket debt stalls.",
      "Lock-Free FastNAT, Priority-Inversion Elimination & Surgical AutoHealer v2: Silences in-tunnel ICMP probes during active combat, adds ~8ns atomic FastNAT, resets poisoned v1 7 Mbps profiles to 18 Mbps with throughput-gated delta-loss rules, enables anti-cheat-safe IFEO ABOVE_NORMAL game scheduling, zero-flap NIC TcpAckFrequency=1 + USO=disabled, and fixes Preferences subtab scroll overlap."
    ]
  },
  "0.9.2": {
    tr: [
      "Çekirdek Seviyesi Arka Plan Upload İzolasyon Kalkanı (Anti-Cheat Güvenli): Bilgisayardaki herhangi bir uygulama veya sistem servisi oyun sırasında 50–150 Mbps anlık yükleme patlaması yaptığında İSS upload sınırını (policer) tetikleyip oyun girdilerinin %14–%91 oranında düşmesine (geri atma / rollback) yol açması kökten engellendi. Özel Windows sürümlerinde (KernelOS/AtlasOS vb.) devre dışı olan pacer.sys yerine doğrudan imzalı WinDivert çekirdek sürücüsüyle yalnızca arka plan yüklemeleri 18 Mbps sınırında yumuşatılır; oyun, WireGuard/FEC, sesli sohbet, DNS ve indirme ACK paketleri sıfır gecikmeyle dokunulmadan geçer.",
      "Otonom Kapalı Döngü Öz-Onarım & 3x FEC Fırtına Kalkanı: Hat üzerinde kayıp, İSS sıçraması veya soket tampon baskısı algılandığı an sistem otomatik olarak çift yönlü 3x FEC Fırtına Kalkanını (0ms + 4ms + 12ms — TR-VPS rölesi ile tam senkron) devreye alır, arka plan yükleme sınırını güvenli seviyeye daraltıp diske kaydeder (smart_lag_autotune.json) ve bir daha aynı takılmanın yaşanmasını önler.",
      "WSAENOBUFS (10055) Soket Tampon Koruması: WireGuard dış soket tamponları 8MB RX / 4MB TX ile optimize edildi ve hem WouldBlock (10035) hem WSAENOBUFS (10055) hatalarında 3 kademeli mikro-beklemeli yeniden gönderim eklendi.",
      "Pencere Bazlı Doğru Kara Kutu Telemetrisi: Kara Kutu artık önceki maçlardan kalan eski TX hatalarını veya yükleme ekranı aralıklarını taşımaz; yalnızca yakalanan pencereye ait gerçek TX hata/aralık verilerini ve aktif Upload Kalkanı / Fırtına Kalkanı / Otonom Onarım durumunu kaydeder."
    ],
    en: [
      "Kernel-Mode Background-Only Outbound Upload Isolation Shield (100% Anti-Cheat Safe): Permanently eliminates ISP upload policer tail-drops (14%–91% packet loss and ENet input rollbacks) triggered by 50–150 Mbps background app upload bursts on gigabit NICs — works even on custom Windows builds (KernelOS/AtlasOS) where ms_pacer is disabled. Smoothly paces bulk background uploads via signed WinDivert (default 18 Mbps) while keeping games, WireGuard/FEC, voice, DNS, and download ACKs completely untouched at 0ms latency.",
      "Autonomous Closed-Loop Self-Healer & Bidirectional 3x FEC Storm-Shield: Automatically detects micro-drops, ISP upload stress, or socket buffer pressure, escalates both client and TR-VPS FEC relay to 3x Storm-Shield (0ms / +4ms / +12ms), tightens and persists the safe background upload ceiling in smart_lag_autotune.json, and relaxes cleanly once the line stays drop-free.",
      "WSAENOBUFS (10055) Socket Hardening: Tuned outer WireGuard UDP buffers to 8 MB RX / 4 MB TX and added 3-step micro-backoff retries for both WouldBlock (10035) and WSAENOBUFS (10055).",
      "Per-Window Accurate Blackbox Telemetry: Fixed stale session-wide TX error / IAT carryover and added live Upload Shield, 3x Storm-Shield, and Auto-Heal status to Blackbox reports."
    ]
  },
  "0.9.1": {
    tr: [
      "Sıfır Gecikmeli Çift-Kopya UDP FEC Paket Kurtarma Kalkanı (TR-VPS UDP 27090): Canlı kara kutu kayıtlarında tespit edilen %0.23-%0.26'lık tekil paket kayıplarını (ENet TickIndexRollback / yürürken geri atma ve tekrarlanan loot etkileşimlerinin ana ağ tetikleyicisi) engellemek için TR-VPS tarafında yerel C epoll FEC rölesi ve istemcide 0.0ms gecikmeli çift-kopya (+4ms kaydırmalı) 1024-bit tekilleştirme katmanı eklendi.",
      "Dinamik MTU 1400 Tam Çerçeve Uyumluluğu (ROB RUN ENet 1400B): Wintun sanal arayüzü ve TR-VPS wg-smartlag MTU'su otomatik PMTU doğrulamasıyla 1400 byte'a yükseltildi (TCP MSS 1360); soygun ve kalabalık alanlardaki büyük ENet paketleri artık 1280B sınırında parçalanmadan/kırpılmadan tek seferde geçer.",
      "16 MB Çekirdek Soket Tamponu & WouldBlock Kurtarma: Dış WireGuard UDP soket tamponları 4MB'den 16MB'ye çıkarıldı, geçici WSAEWOULDBLOCK hatalarında anlık yeniden gönderim eklendi ve gerçek Win32 hata kodları Kara Kutu raporuna işlendi.",
      "Kara Kutu Kör Nokta Düzeltmesi: %0.05+ WireGuard kaybı, soket TX hatası veya 68ms+ tick düzensizliği varken artık 'sorun yok' denmez; FEC tarafından kurtarılan paket sayısı ve gerçek maks TX/RX paket boyutları canlı kaydedilir."
    ],
    en: [
      "Zero-Latency Bidirectional UDP FEC Packet Recovery Shield (TR-VPS UDP 27090): Added a native C epoll FEC relay on TR-VPS and an O(1) 1024-bit deduplication + staggered +4ms redundant-copy engine on the client to eliminate the 0.23%-0.26% single-packet micro-drops that trigger ENet TickIndexRollback rubberbanding during crowded looting with 0.0ms added latency.",
      "Dynamic MTU 1400 Full-Frame Alignment (ENet 1400B): Automatically probes and aligns both Wintun NlMtuBytes and TR-VPS wg-smartlag to 1400B (TCP MSS 1360, automatic 1280B fallback on constrained links) so large crowded-area ENet packets transmit unfragmented.",
      "16 MB Physical UDP Socket Buffers & WouldBlock Retry: Upgraded outer WireGuard socket buffers from 4 MB to 16 MB, added single-yield retry on transient WSAEWOULDBLOCK errors, and captured exact Win32 OS error codes in Blackbox telemetry.",
      "Blackbox Diagnostic Blind-Spot Fix: Never labels sessions with >=0.05% tunnel loss or TX send errors as nominal; now tracks max TX/RX packet bytes, TX IAT, exact OS error codes, and live FEC-recovered packet counts."
    ]
  },
  "0.9.0": {
    tr: [
      "Oyun İçi Alt-Tab Yapan Güncelleme Bildirimi Tamamen Kaldırıldı: Masaüstünde odak çalan harici bildirim penceresi kökten silindi ve otomatik güncelleme artık Windows SHQueryUserNotificationState ile tam ekran oyunları/uygulamaları algılayıp asla bölmez.",
      "Tek Butonlu Akıllı Çoklu Servis İSS, DNS & Strateji Motoru: İSS & Strateji sekmesindeki dağınık 3 buton tek bir akıllı analiz motorunda birleştirildi; 3 kaynaktan oylamalı İSS tespiti, 3 turlu en hızlı DoH DNS seçimi, servis bazlı erişim engeli matrisi (Discord, Roblox, Gofile ve özel uygulamalar) ve servis başına ayrı en hızlı strateji ataması eklendi.",
      "Canlı Oyun Sunucusu Bölge Radarı & Gerçek Çoklu Oyun Ping Gösterimi: SmartLag artık Roblox ve diğer oyunlarda yanlışlıkla ROB RUN'ın EU-0 pingini göstermez; bağlanılan gerçek sunucu IP'sini, şehir/bölge bilgisini (ör. Frankfurt EU vs Los Angeles ABD-Batı) canlı tespit eder ve oyun sizi Avrupa dışı yüksek pingli sunucuya attığında anında uyarır.",
      "ROB RUN Soygun & TR-VPS Çekirdek İyileştirmeleri: TR-VPS WireGuard MTU 1380'e yükseltildi, Türk Telekom hattında 2.2 kat daha yüksek jitter yarattığı A/B testiyle kanıtlanan DSCP CS4 temiz CS0'a alındı, fq_codel zamanlaması 3ms/50ms'ye daraltıldı ve soygun sırasında yoğun arka plan yayını/overlay tespit eden akıllı performans danışmanı eklendi."
    ],
    en: [
      "100% Eliminated Fullscreen Game Alt-Tab from Update Notifications: Completely removed the focus-stealing floating update toast window and hardened silent auto-updates with Windows SHQueryUserNotificationState fullscreen detection.",
      "Unified Single-Button Multi-Service ISP, DNS & Strategy Optimizer: Replaced the 3 separate auto buttons with one comprehensive 4-stage engine featuring 3-source consensus ISP detection, 3-round median DoH DNS benchmarking, per-service reachability/block diagnostics, and automatic per-service optimal DPI strategy overrides.",
      "Live Multi-Game Server Region Radar & Honest Per-Game Ping: SmartLag no longer displays ROB RUN's Luxembourg ping while playing Roblox or other games; it identifies the real connected server IP, city/region (e.g. Frankfurt EU vs Los Angeles US-West), warns immediately on non-EU high-ping matchmaking, and accelerates verified ICMP-responsive EU game edges.",
      "ROB RUN Heist & TR-VPS Kernel Hardening: Raised TR-VPS WireGuard MTU to 1380 (eliminating >1280B heist packet fragmentation drops), switched from ISP-policed DSCP CS4 to clean CS0 (2.2x lower jitter verified in live A/B testing), tightened fq_codel to 3ms/50ms, and added contextual in-app stutter advisor tips."
    ]
  },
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
