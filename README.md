# Security Monitoring & Incident Response Lab

![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat&logo=docker&logoColor=white)
![Nginx](https://img.shields.io/badge/Nginx-009639?style=flat&logo=nginx&logoColor=white)
![Grafana](https://img.shields.io/badge/Grafana-F46800?style=flat&logo=grafana&logoColor=white)
![Loki](https://img.shields.io/badge/Grafana%20Loki-F46800?style=flat&logo=grafana&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red?style=flat)

## 1. Tujuan Proyek
Proyek ini bertujuan membangun fondasi pemantauan keamanan infrastruktur (*security monitoring*) berbasis container dari nol pada host Linux, lengkap dengan aturan deteksi yang dipetakan ke kerangka kerja **MITRE ATT&CK**. Selain itu, proyek ini mensimulasikan intrusi nyata dari mesin penyerang (Kali Linux) serta penanganannya melalui siklus **Incident Response** menyeluruh, menghasilkan laporan pasca-insiden dan *playbook* triase L1 bagi tim IT Support.

---

## 2. Arsitektur Lab
Lab berjalan menggunakan dua VM terisolasi pada jaringan **VirtualBox Host-only** (`192.168.56.0/24`) agar seluruh aktivitas simulasi serangan tetap aman dan terkurung:

```text
[Kali Linux VM] --- (Simulasi Serangan) ---> [Ubuntu Server VM: ubuntu-lab]
                                                |-- Nginx (Reverse Proxy + TLS) --> Backend App
                                                |-- OpenSSH Server + UFW Firewall
                                                |
                                                |-- Logs (auth.log, ufw.log, nginx access.log)
                                                |       └──> Grafana Alloy ──> Loki (Log Storage)
                                                |
                                                |-- Metrics (CPU, RAM, Disk)
                                                |       └──> node_exporter ──> VictoriaMetrics
                                                |
                                                └──> Grafana (Dashboard "Security Overview" & Alerting)
```

*(Diagram visual dapat dilihat pada `docs/architecture.png`)*

### Komponen Utama
* **Docker & Docker Compose:** Orkestrasi seluruh layanan pemantauan secara terisolasi.
* **Nginx:** *Reverse proxy* dengan enkripsi SSL/TLS (HTTPS) dan pencatatan log akses web.
* **UFW (Uncomplicated Firewall):** Pembatasan port host dan pencatatan paket yang diblokir (`ufw.log`).
* **Grafana Alloy:** *Log collector* yang membaca log sistem dan aplikasi lalu meneruskannya ke Loki.
* **Loki & VictoriaMetrics:** Penyimpanan log terpusat (LogQL) dan metrik kesehatan server (*time-series*).
* **Grafana:** Visualisasi dashboard (*Security Overview*) dan manajemen aturan peringatan (*alerting*).

---

## 3. Cara Menjalankan
### Prasyarat
* Linux host (Ubuntu Server 24.04 LTS direkomendasikan)
* Docker & Docker Compose terinstal
* UFW aktif dengan izin port `22`, `80`, `443`, dan `3000`

### Langkah Deployment
1. **Clone repositori ini:**
   ```bash
   git clone https://github.com/Q1zR1/sec-monitoring-lab.git
   cd sec-monitoring-lab
   ```
2. **Siapkan file environment (jangan pernah commit file `.env`):**
   ```bash
   cp .env.example .env
   nano .env   # Ubah GRAFANA_ADMIN_PASSWORD dengan password kuat
   ```
3. **Buat sertifikat SSL self-signed untuk lab:**
   ```bash
   mkdir -p nginx/certs nginx/logs
   openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
     -keyout nginx/certs/lab.key -out nginx/certs/lab.crt \
     -subj "/C=ID/O=Lab/CN=ubuntu-lab"
   ```
4. **Jalankan seluruh stack:**
   ```bash
   docker compose up -d
   docker compose ps
   ```
5. **Akses Grafana:** Buka browser ke `http://<UBUNTU_IP>:3000` dan login menggunakan kredensial dari `.env`.

---

## 4. Detection Catalog (Pemetaan MITRE ATT&CK)
Seluruh aturan deteksi dikonfigurasi di Grafana Alerting menggunakan **LogQL** dan **PromQL**. Daftar lengkap beserta *tuning log* untuk pengurangan *false positive* tersedia di [`docs/detection-catalog.md`](docs/detection-catalog.md).

| ID | Nama Deteksi | Teknik MITRE ATT&CK | Sumber Log | Logika Ambang Batas | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R1** | SSH Brute Force | `T1110` Brute Force | `auth.log` | > 10 login gagal dari 1 IP dalam 5 menit | High |
| **R2** | Port Scan | `T1046` Network Service Discovery | `ufw.log` | > 30 paket diblokir dari 1 IP dalam 1 menit | Medium |
| **R3** | Pola Serangan Web (SQLi/LFI/XSS) | `T1190` Exploit Public-Facing Application | `nginx access.log` | ≥ 1 request berpola mencurigakan dalam 5 menit | High |
| **R4** | Pemindaian Direktori Web | `T1595.003` Wordlist Scanning | `nginx access.log` | > 30 respons `404` dari 1 IP dalam 1 menit *(exclude `/favicon.ico`)* | Medium |
| **R5** | Login SSH Sukses Tak Dikenal | `T1078` Valid Accounts | `auth.log` | ≥ 1 login sukses dari IP selain IP admin | High |
| **R6** | Disk Hampir Penuh | *(Operasional)* | VictoriaMetrics | Penggunaan disk > 85% | Medium |

---

## 5. Simulasi Serangan & Incident Response
Simulasi dilakukan secara terkontrol dari Kali Linux VM ke `ubuntu-lab` meliputi:
1. **Reconnaissance:** `nmap` port scanning (memicu **R2**).
2. **Web Discovery & Exploitation:** `gobuster` directory brute-force (memicu **R4**) serta payload SQLi, Path Traversal, dan XSS via `curl` (memicu **R3**).
3. **Credential Access & Initial Access:** `hydra` SSH brute-force ke akun berpassword lemah (memicu **R1** dan **R5**).
4. **Persistence:** Penanaman kunci SSH asing (`T1098.004`) dan cron job (`T1053.003`).

Seluruh insiden ditangani melalui siklus **Detection & Triage → Containment → Eradication → Recovery & Hardening** (menonaktifkan login password SSH dan mewajibkan autentikasi kunci `ed25519`).

* **Laporan Pasca-Insiden:** [`docs/incident-reports/IR-2026-001.md`](docs/incident-reports/IR-2026-001.md)
* **Playbook Triase L1 (IT Support):** [`docs/playbooks/ssh-brute-force-L1.md`](docs/playbooks/ssh-brute-force-L1.md)
* **Bukti Screenshot:** [`docs/evidence/`](docs/evidence/)

---

## 6. Keterbatasan Lab vs. Lingkungan Production
| Aspek | Kondisi Lab Saat Ini | Standar Production |
| :--- | :--- | :--- |
| **Firewall & Docker** | Aturan UFW tidak otomatis memblokir port yang dipublikasikan Docker | Pemasangan aturan filter di rantai `DOCKER-USER` atau firewall eksternal |
| **Enkripsi Internal** | Sertifikat SSL *self-signed* & komunikasi internal HTTP | Sertifikat resmi (CA/Let's Encrypt) dan TLS *end-to-end* antar komponen |
| **Alerting** | Dilihat secara manual melalui UI Grafana | Terintegrasi ke notifikasi *real-time* (Slack/Telegram/PagerDuty) |
| **Retention & Skala** | 1 host Linux dengan retensi metrik 7 hari | Multi-host, *high availability*, dan retensi log jangka panjang |

---

## 7. Struktur Repositori
```text
sec-monitoring-lab/
├── README.md
├── docker-compose.yml
├── .env.example
├── .gitignore
├── nginx/
│   └── default.conf
├── loki/
│   └── loki-config.yml
├── alloy/
│   └── config.alloy
├── victoriametrics/
│   └── scrape.yml
├── grafana/
│   ├── provisioning/datasources/datasources.yml
│   └── dashboards/security-overview.json
└── docs/
    ├── architecture.png
    ├── detection-catalog.md
    ├── incident-reports/IR-2026-001.md
    ├── playbooks/ssh-brute-force-L1.md
    └── evidence/
```

---

## 8. Skill yang Diperagakan
* **Infrastructure & Container Security:** Docker, Docker Compose, Nginx Reverse Proxy (TLS), UFW, Linux System Hardening.
* **Observability & Log Analysis:** Grafana, Grafana Alloy, Loki (LogQL), VictoriaMetrics (PromQL).
* **Security Operations:** MITRE ATT&CK Mapping, Detection Engineering, False Positive Tuning, Incident Response, Playbook/SOP Writing.

---
*Catatan Etika: Seluruh aktivitas pengujian keamanan dan simulasi serangan dalam repositori ini dilakukan secara eksklusif di lingkungan laboratorium virtual milik pribadi yang terisolasi.*