# Network Dashboard — Feature Summary

> สรุป feature ทั้งหมด พร้อม architecture และ API ที่มี
> สำหรับ setup instructions ดู [README.md](./README.md)

---

## 🎯 จุดประสงค์

Web Dashboard ที่ดึงข้อมูลจาก **FortiGate 60F** + **MikroTik CCR2004**
มาแสดง real-time + เก็บประวัติ 365 วัน เพื่อ monitor network
และตรวจจับภัยคุกคามในองค์กร

---

## 🏗️ Architecture

```
[Devices LAN 192.168.0.x, 192.168.1.x]
        │
        ▼
[MikroTik CCR2004]  ─── REST: /ip/arp + /ip/dhcp-server/lease
   <mikrotik-lan-ip>   (LAN side)
   <mikrotik-wan-ip>   (FortiGate side)
        │
        ▼
[FortiGate 60F]  ─── REST: resource / interface / sessions / UTM logs
   <fortigate-ip>
        │
        ▼
   Internet

[Ubuntu Server <dashboard-host-ip>]
└─ Docker: fortigate-dashboard
    ├─ Python Flask (port 5000)
    ├─ SQLite (./data/fortigate.db, 365-day retention)
    └─ Background collector (every 5s)
```

---

## 🔴 Live Tab — Real-time (refresh ทุก 5 วินาที)

### Stats Cards
| Metric | แสดงอะไร |
|---|---|
| **CPU Usage** | % CPU ของ FortiGate |
| **Memory Usage** | % RAM ของ FortiGate |
| **Active Sessions** | จำนวน connection ที่กำลังเปิด |
| **TX (ส่งออก)** | Mbps upload จาก LAN ออก Internet |
| **RX (รับเข้า)** | Mbps download จาก Internet เข้า LAN |

### Bandwidth Chart
- กราฟเส้น TX/RX ตามเวลา
- **Hover** เห็น tooltip + เส้น crosshair บอกค่าทุกจุด

### Security Threats Panel
- Summary cards 4 สี — Critical / High / Medium / Low
- ตาราง: IP → MAC → ชื่อเครื่อง → Device → Severity → Threats chips → Count → Last Seen → **Actions**
- ปุ่ม **🔄 Re-check** — query FortiGuard categorization ปัจจุบัน แสดงเปรียบเทียบกับตอนเกิด event (จับ False Positive)
- ปุ่ม **🗑️ Delete** — ลบ row ออกจาก DB
- ดึงจาก 4 แหล่ง: Antivirus / IPS / DNS Filter / Application Control

### Application Usage Panel
- เห็นว่าเครื่องไหนใช้แอปอะไร (Facebook, YouTube, Line, BitTorrent, NTP ฯลฯ)
- Categorize ตาม: Web.Client, Network.Service, Social.Media, P2P, ฯลฯ
- **Block**: Botnet + Proxy/Tor
- **Monitor**: ทุกอย่างอื่น (รวม P2P, Game, Social)

### Web Activity Panel
- ตาราง: IP → MAC → ชื่อเครื่อง → Device → เว็บที่เข้า (chips) → req. count → last seen
- รวม **HTTPS sites ที่ identify ได้จาก SNI** (ไม่ต้อง SSL inspection)

---

## 📅 History Tabs

| Tab | ระยะเวลา | ใช้สำหรับ |
|---|---|---|
| 📊 **24 ชั่วโมง** | วันนี้ | Daily monitoring |
| 📅 **7 วัน** | สัปดาห์ | Weekly trend |
| 🗓️ **30 วัน** | เดือน | Monthly report |
| 📆 **1 ปี** | 365 วัน | Audit / compliance / สอบสวน |

แต่ละ tab แสดง: Bandwidth chart + Threats summary + App Usage + Top 15 Sites + Web Activity

---

## 🔌 API Endpoints

| Endpoint | Method | คำอธิบาย |
|---|---|---|
| `/api/data` | GET | Live metrics (CPU/RAM/sessions/bw + webfilter today) |
| `/api/history?range=day\|week\|month\|year` | GET | Bandwidth + web activity history |
| `/api/threats` | GET | Today's security threats |
| `/api/threats/history?range=...` | GET | Historical threats |
| `/api/app-usage` | GET | Today's application usage |
| `/api/app-usage/history?range=...` | GET | Historical app usage |
| `/api/url-rating?url=X,Y,Z` | GET | FortiGuard URL category lookup (24h cache) |
| `/api/threat/delete?srcip=&threat=&day=` | POST/DELETE | Remove entries from security_events |
| `/api/status` | GET | Connection health |

---

## 💾 SQLite Schema (5 tables)

| Table | Stores |
|---|---|
| `bandwidth_history` | TX/RX averaged per minute |
| `system_stats` | CPU/RAM/Sessions per minute |
| `web_activity` | URL per IP, aggregated by day |
| `security_events` | Threats (virus/ips/dns/app-ctrl), aggregated by day |
| `ip_info` | IP → MAC → hostname → device type |

**Retention:** 365 วัน (auto-cleanup ทุกวัน) — ขนาดประมาณ **~80-150 MB/ปี**

---

## 🛡️ FortiGate Security Profiles ที่เปิดอยู่

| Profile | สถานะ | จุดประสงค์ |
|---|---|---|
| **Antivirus** (`default`) | ✅ | Scan virus ใน HTTP plain |
| **Web Filter** (`monitor_webfilter`) | ✅ | Log all URLs |
| **DNS Filter** (`default`) | ✅ | Block malicious/botnet/phishing domains |
| **IPS** (`default`) | ✅ | Detect exploit signatures |
| **Application Control** (`monitor_appctrl`) | ✅ | Identify apps + block Botnet/Proxy |
| **SSL Deep Inspection** | ❌ | (ต้อง deploy CA cert ก่อนเปิด) |

---

## 🎨 UI Features

- 🇹🇭 **Thai language** ครบทุก section
- 🖱️ **ลากขอบคอลัมน์ได้** (resize) + double-click reset — widths persist across re-render
- 🎯 **Hover tooltips** บน chart พร้อม crosshair
- 🟢 **Status badge** สีเขียว/แดง บอกว่า connect FortiGate ได้ไหม
- 🌈 **Color-coded severity badges**
- 📱 **Responsive design** (มือถือใช้ได้)
- 🔄 **Auto-refresh** ทุก 5 วินาที (Live tab)

---

## ⚙️ Tech Stack

**Backend:**
- Python 3.x
- Flask
- requests
- SQLite (built-in)

**Frontend:**
- Vanilla JavaScript (no framework)
- Chart.js 4.4.1 (CDN)
- CSS Grid + Flexbox

**Infrastructure:**
- Docker + docker compose
- Ubuntu Server

---

## 🔐 Security

- `.env` chmod 600 + `.gitignore` block — secrets ไม่ขึ้น git
- API tokens เป็น read-only profile บน FortiGate
- MikroTik ใช้ read-only user + IP-restricted REST service
- SQLite mounted volume — log ไม่อยู่ใน image
- Self-signed cert support สำหรับ MikroTik
- Dashboard ไม่มี auth — ต้องอยู่หลัง reverse proxy ก่อนเปิด WAN

---

## 📈 ตัวอย่างการตรวจจับ — เคสจริง

ระบบจับได้ในวันแรกที่ใช้งาน:

**เครื่อง:** `192.168.1.x` (hostname: `<workstation>`, Windows)
**MAC:** `00:00:5e:00:53:xx`

| Pattern | หลักฐาน |
|---|---|
| ใช้ Torrent client | User-Agent = `MediaGet2 3.01.4333` |
| เข้า Tracker | `bt.t-ru.org` (rutracker.org RU) |
| BitTorrent ถูก block | App Control block 63 sessions ในวันเดียว |
| พยายามหลบ block | DNS query `opentor.org` (Tor web proxy) |
| Tor ถูก block | DNS Filter block category Malicious Websites |

**ผลลัพธ์:** evidence ครบสำหรับรายงาน HR/IT manager — IP, MAC, hostname, timestamp, ลำดับเหตุการณ์

---

## 🔮 แผนพัฒนาต่อ (ยังไม่ได้ทำ)

- [ ] Email/Line alert เมื่อ severity = High/Critical
- [ ] SSL Deep Inspection (ต้อง deploy CA cert ผ่าน GPO ก่อน)
- [ ] Multi-FortiGate support (ดูหลาย site ในที่เดียว)
- [ ] User authentication + role-based access
- [ ] Export rapport PDF
- [ ] Slack/MS Teams webhook integration

---

## 📂 Files in Repo

```
network-dashboard/
├── fortigate_dashboard.py    Main app (Flask + collector + HTML/JS)
├── Dockerfile                Container build
├── docker-compose.yml        Service config
├── .env.example              Template for credentials
├── .gitignore                Blocks .env, data/, __pycache__
├── README.md                 Setup instructions
└── SUMMARY.md                This file — feature catalog
```

---

*Last updated: 2026-05-29*
