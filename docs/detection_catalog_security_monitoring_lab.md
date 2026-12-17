# Detection Catalog

Dokumen ini berisi daftar aturan deteksi (*detection rules*) yang diterapkan pada **Grafana Alerting** untuk proyek **Security Monitoring & Incident Response Lab**, lengkap dengan pemetaan kerangka kerja **MITRE ATT&CK**, detail query, serta catatan *tuning* untuk mengurangi *false positive*.

## 1. Ringkasan Aturan Deteksi (R1 – R6)

Seluruh aturan dievaluasi setiap **1 menit** (`evaluation group: security-rules`) dengan `Alert state if no data = Normal` agar tidak menghasilkan status *NoData* palsu saat lalu lintas sepi.

| ID | Nama Deteksi | Teknik MITRE ATT&CK | Sumber Data | Logika & Ambang Batas | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R1** | SSH Brute Force | `T1110` Brute Force | `auth.log` (Loki) | $> 10$ login gagal dari 1 IP dalam 5 menit | **High** |
| **R2** | Port Scan | `T1046` Network Service Discovery | `ufw.log` (Loki) | $> 30$ paket diblokir dari 1 IP dalam 1 menit | **Medium** |
| **R3** | Pola Serangan Web (SQLi, LFI, XSS) | `T1190` Exploit Public-Facing Application | `nginx access.log` (Loki) | $\ge 1$ request berpola mencurigakan dalam 5 menit | **High** |
| **R4** | Pemindaian Direktori Web | `T1595.003` Wordlist Scanning | `nginx access.log` (Loki) | $> 30$ respons `404` dari 1 IP dalam 1 menit *(exclude `/favicon.ico`)* | **Medium** |
| **R5** | Login SSH Sukses Tak Dikenal | `T1078` Valid Accounts | `auth.log` (Loki) | $\ge 1$ login sukses dari IP selain IP admin (`192.168.56.1`) | **High** |
| **R6** | Disk Hampir Penuh | *(Operasional)* | VictoriaMetrics | Penggunaan ruang disk $> 85\%$ | **Medium** |

---

## 2. Detail Query LogQL & PromQL

### R1: SSH Brute Force (`T1110`)
* **Data Source:** Loki
* **Threshold:** `IS ABOVE 10`
* **Query:**
  ```logql
  sum by (ip) (count_over_time({job="auth"} |= "Failed password" | regexp "from (?P<ip>[0-9.]+) port" [5m]))
  ```

### R2: Port Scan (`T1046`)
* **Data Source:** Loki
* **Threshold:** `IS ABOVE 30`
* **Query:**
  ```logql
  sum by (ip) (count_over_time({job="ufw"} |= "UFW BLOCK" | regexp "SRC=(?P<ip>[0-9.]+)" [1m]))
  ```

### R3: Pola Serangan Web — SQLi, Path Traversal, XSS (`T1190`)
* **Data Source:** Loki
* **Threshold:** `IS ABOVE 0`
* **Query:**
  ```logql
  sum(count_over_time({job="nginx_access"} |~ `(?i)(union(%20|\+)+select|%27|\.\./|/etc/passwd|<script|%3Cscript)` [5m]))
  ```

### R4: Pemindaian Direktori Web (`T1595.003`)
* **Data Source:** Loki
* **Threshold:** `IS ABOVE 30`
* **Query (Setelah Tuning):**
  ```logql
  sum by (ip) (count_over_time({job="nginx_access"} | pattern `<ip> <_> <_> [<_>] "<method> <uri> <_>" <status> <_>` | status="404" | uri!="/favicon.ico" [1m]))
  ```

### R5: Login SSH Sukses dari IP Tak Dikenal (`T1078`)
* **Data Source:** Loki
* **Threshold:** `IS ABOVE 0`
* **Query:**
  ```logql
  sum by (ip) (count_over_time({job="auth"} |= "Accepted password" != "from 192.168.56.1 " | regexp "from (?P<ip>[0-9.]+) port" [5m]))
  ```
* *Catatan:* `192.168.56.1` adalah *allowlist* IP host administrator di jaringan Host-only VirtualBox.

### R6: Disk Hampir Penuh (Operasional)
* **Data Source:** VictoriaMetrics
* **Threshold:** `IS ABOVE 85`
* **Query:**
  ```promql
  (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"}) * 100
  ```

---

## 3. Tuning Log (Pengurangan False Positive)

| Tanggal | Rule ID | Masalah (*False Positive*) | Perubahan yang Dilakukan | Alasan |
| :--- | :--- | :--- | :--- | :--- |
| Desember 2026 | **R4** | Akses normal dari browser sering memicu status `404` karena permintaan otomatis `/favicon.ico` | Menambahkan filter `\| uri!="/favicon.ico"` pada query LogQL | Mencegah lalu lintas normal pengguna memicu alert pemindaian direktori |
| Desember 2026 | **R5** | Login sah dari laptop administrator ikut memicu alert *unknown IP* | Menambahkan pengecualian `!= "from 192.168.56.1 "` (*allowlist*) | Mengurangi kebisingan (*alert fatigue*) untuk akses administratif yang sah |
| Desember 2026 | **R1 – R5** | Alert berstatus `NoData` saat tidak ada kejadian serangan | Mengatur `Alert state if no data = Normal` pada konfigurasi Grafana | Loki mengembalikan hasil kosong jika tidak ada log yang cocok dengan filter |

---

## 4. Ide Pengembangan Deteksi Pasca-Hardening

Setelah proses *hardening* selesai (autentikasi password SSH dinonaktifkan dan diwajibkan menggunakan kunci `ed25519`), pola log pada `/var/log/auth.log` berubah: percobaan *brute force* tidak lagi mencatat baris `Failed password`.

Pengembangan aturan berikutnya yang disarankan:
1. **R1b — SSH Invalid Auth / Preauth Disconnect:** Memantau pola `Disconnected from authenticating user` atau `Received disconnect` berulang dari satu IP dalam 5 menit.
2. **R5b — Accepted Publickey Anomaly:** Memantau baris `Accepted publickey` dari IP di luar *allowlist* administrator.
3. **Deteksi Persistence Lokal:** Menambahkan aturan untuk memantau perubahan pada file `~/.ssh/authorized_keys` atau pembuatan `crontab` baru (`T1098.004` dan `T1053.003`).