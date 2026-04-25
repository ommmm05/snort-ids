# SnortIDS Dashboard

A full-stack, real-time Intrusion Detection System dashboard for **Snort 3**.  
Built with Python Flask (backend) + Vanilla JS + Chart.js (frontend).  
Real-time updates via **Server-Sent Events (SSE)** — no WebSockets, no heavy dependencies.

---

## Features

| Feature | Details |
|---------|---------|
| Live alert feed | SSE push — zero page refresh |
| 6 dashboard pages | Dashboard, Alerts, Analytics, Rules, Modules, Terminal |
| Demo mode | Auto-activates when Snort isn't installed — simulates real traffic |
| Alert timeline | Bar chart — last 15 minutes |
| Protocol donut | TCP/IPv4/IPv6/UDP/ICMPv6/ARP breakdown |
| Severity chart | Horizontal bar — HIGH/MEDIUM/LOW/INFO |
| Top sources | Ranked attacker IP list |
| Rule editor | Live edit + save Snort rules + 8 quick templates |
| Module status | Live stats for all Snort preprocessors |
| CSV export | Filtered alerts as downloadable CSV |
| Start/Stop Snort | Direct engine control from UI |
| Test alert | Inject a simulated alert instantly |
| Responsive | Works on tablet/mobile |

---

## Quick Start

```bash
git clone <your-repo>
cd snort-ids
chmod +x start.sh
./start.sh
```

Open **http://localhost:5000** in your browser.

> The dashboard runs in **demo mode** automatically if Snort is not installed.  
> You'll see live simulated traffic immediately.

---

## Manual Install

```bash
cd snort-ids
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cd backend
python3 app.py
```

---

## Live Mode (with real Snort)

Set environment variables and run:

```bash
export SNORT_LOG=/var/log/snort/alert_fast.txt
export SNORT_RULES=/usr/local/etc/rules/local.rules
./start.sh
```

Then click **Start Snort** in the UI to launch the engine.

---

## Project Structure

```
snort-ids/
├── backend/
│   └── app.py              ← Flask server + SSE + API routes + alert parser
├── frontend/
│   ├── templates/
│   │   └── index.html      ← 6-page SPA, sidebar, modals
│   └── static/
│       ├── css/main.css    ← Full dark theme (IBM Plex fonts)
│       └── js/app.js       ← SSE client, Chart.js, all UI logic
├── rules/
│   └── local.rules         ← 8 default Snort rules
├── requirements.txt        ← Only: flask==3.0.3
├── start.sh                ← One-command launch
└── README.md
```

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/` | Dashboard UI |
| `GET`  | `/api/stream` | SSE real-time event stream |
| `GET`  | `/api/stats` | Full stats JSON payload |
| `GET`  | `/api/alerts?limit=100&severity=HIGH&proto=TCP&q=search` | Filtered alerts |
| `GET`  | `/api/rules` | Load rules file |
| `POST` | `/api/rules` | Save rules (`{content: "..."}`) |
| `POST` | `/api/snort/start` | Start Snort (`{interface, config, rules}`) |
| `POST` | `/api/snort/stop` | Stop Snort |
| `GET`  | `/api/snort/status` | Engine status |
| `POST` | `/api/clear` | Clear all in-memory data |
| `POST` | `/api/test-alert` | Inject a test alert |

---

## Snort 3 Installation (Kali / Ubuntu)

### Step 0 — Pre-requisites
```bash
sudo apt-get install -y build-essential autotools-dev libdumbnet-dev \
  libluajit-5.1-dev libpcap-dev zlib1g-dev pkg-config libhwloc-dev \
  cmake liblzma-dev openssl libssl-dev cpputest libsqlite3-dev \
  libtool uuid-dev git autoconf bison flex libcmocka-dev \
  libnetfilter-queue-dev libunwind-dev libmnl-dev ethtool libjemalloc-dev
```

### Step 1 — PCRE 8.45
```bash
cd ~/snort
wget -4 https://sourceforge.net/projects/pcre/files/pcre/8.45/pcre-8.45.tar.gz
tar -xzvf pcre-8.45.tar.gz && cd pcre-8.45
./configure && make && sudo make install && cd ..
```

### Step 2 — gperftools 2.9.1
```bash
wget -4 https://github.com/gperftools/gperftools/releases/download/gperftools-2.9.1/gperftools-2.9.1.tar.gz
tar xzvf gperftools-2.9.1.tar.gz && cd gperftools-2.9.1
./configure && make && sudo make install && cd ..
```

### Step 3 — Ragel 6.10
```bash
wget -4 http://www.colm.net/files/ragel/ragel-6.10.tar.gz
tar -xzvf ragel-6.10.tar.gz && cd ragel-6.10
./configure && make && sudo make install && cd ..
```

### Step 4 — Boost 1.77.0 (download only)
```bash
wget -4 https://boostorg.jfrog.io/artifactory/main/release/1.77.0/source/boost_1_77_0.tar.gz
tar -xvzf boost_1_77_0.tar.gz
```

### Step 5 — Hyperscan 5.4.2
```bash
wget -4 https://github.com/intel/hyperscan/archive/refs/tags/v5.4.2.tar.gz
tar -xvzf v5.4.2.tar.gz
mkdir ~/snort/hyperscan-5.4.2-build && cd hyperscan-5.4.2-build
cmake -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DBOOST_ROOT=~/snort/boost_1_77_0/ ../hyperscan-5.4.2
make && sudo make install && cd ..
```

### Step 6 — Flatbuffers 2.0.0
```bash
wget -4 https://github.com/google/flatbuffers/archive/refs/tags/v2.0.0.tar.gz \
     -O flatbuffers-v2.0.0.tar.gz
tar -xzvf flatbuffers-v2.0.0.tar.gz
mkdir flatbuffers-build && cd flatbuffers-build
cmake ../flatbuffers-2.0.0 && make && sudo make install && cd ..
```

### Step 7 — DAQ 3.0.13
```bash
wget -4 https://github.com/snort3/libdaq/archive/refs/tags/v3.0.13.tar.gz \
     -O libdaq-3.0.13.tar.gz
tar -xzvf libdaq-3.0.13.tar.gz && cd libdaq-3.0.13
./bootstrap && ./configure && make && sudo make install && cd ..
```

### Step 8 — Update shared libraries
```bash
sudo ldconfig
```

### Step 9 — Snort 3.1.74.0
```bash
wget https://github.com/snort3/snort3/archive/refs/tags/3.1.74.0.tar.gz \
     -O snort3-3.1.74.0.tar.gz
tar -xzvf snort3-3.1.74.0.tar.gz && cd snort3-3.1.74.0
./configure_cmake.sh --prefix=/usr/local --enable-jemalloc
cd build && make && sudo make install
```

### Step 10 — PulledPork3
```bash
git clone https://github.com/shirkdog/pulledpork3.git
cd ~/snort/pulledpork3
sudo mkdir /usr/local/bin/pulledpork3
sudo cp pulledpork.py /usr/local/bin/pulledpork3
sudo cp -r lib/ /usr/local/bin/pulledpork3
sudo chmod +x /usr/local/bin/pulledpork3/pulledpork.py
sudo mkdir /usr/local/etc/pulledpork3
sudo cp etc/pulledpork.conf /usr/local/etc/pulledpork3/
```

---

## Disable LRO/GRO (Required for accurate inspection)

```bash
sudo nano /etc/systemd/system/snort-iface.service
```

```ini
[Unit]
Description=Ethtool Configuration for Network Interface
[Service]
Requires=network.target
Type=oneshot
ExecStart=/sbin/ethtool -K eth0 gro off
ExecStart=/sbin/ethtool -K eth0 lro off
[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable snort-iface
sudo systemctl start snort-iface
```

---

## Run Snort Manually

```bash
sudo /usr/local/snort3/bin/snort \
  -c /usr/local/snort3/etc/snort/snort.lua \
  -R /usr/local/etc/rules/local.rules \
  -i eth0 \
  -A alert_fast
```

---

## Your Real Test Run Results (commands_IDS.docx)

| Metric | Value |
|--------|-------|
| Packets received | 3,247 |
| Packets analyzed | 3,246 |
| Bytes captured | ~1.37 MB |
| **Total alerts triggered** | **135** |
| TCP sessions | 121 |
| UDP sessions | 17 |
| ICMP sessions | 13 |
| Port scan trackers | 228 |
| Bad TCP4 checksums | 1,260 (NIC offload — benign) |
| Stream prunes | 58 |
| Runtime | 175.7 seconds (2:55) |

---

## Tech Stack

- **Backend**: Python 3, Flask 3.0.3 (only dependency)
- **Realtime**: Server-Sent Events (SSE) — no WebSockets, no Socket.IO
- **Frontend**: HTML5, CSS3, Vanilla JS (no React/Vue/jQuery)
- **Charts**: Chart.js 4.4.1 (CDN)
- **Fonts**: IBM Plex Sans + IBM Plex Mono (Google Fonts CDN)
- **State**: In-memory Python deque/defaultdict (no database)
