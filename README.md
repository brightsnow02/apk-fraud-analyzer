# 🏦 BOI APK Fraud Analyzer

> AI-Powered Android Malware Detection System for Bank of India's Cyber Security Division

An end-to-end security platform that analyzes Android APK files for malware, spyware, banking trojans, and RATs using static analysis, VirusTotal threat intelligence, and Large Language Models — delivering actionable intelligence in seconds.

---

## 🎯 What It Does

Most APK scanners tell you *what* is in a file. This system tells you *what it does* — in plain English, with the exact malicious code highlighted and explained by AI.

```
Upload APK → VirusTotal Check → MobSF Static Analysis
     → Smart File Targeting → AI Source Code Analysis
          → Risk Score + PDF Report
```

---

## 🚀 Key Features

- **VirusTotal Integration** — Cross-references APK hash against 70+ antivirus engines before analysis begins
- **MobSF Static Analysis** — Deep inspection of permissions, manifest, certificate, URLs, trackers, and API calls
- **Smart File Targeting** — Instead of scanning all 100+ decompiled files, extracts only services and receivers from the Android manifest — the actual attack surface
- **Keyword-Based Context Extraction** — Scans full source files for 30+ suspicious API calls, extracts only the relevant lines with surrounding context — reducing token usage by 90%
- **LLM-Powered Code Explanation** — GPT-4o-mini reads actual decompiled Java and explains exactly what malicious functions do in plain English
- **MITRE ATT&CK Mapping** — Maps findings to industry-standard mobile attack techniques
- **Automated PDF Reports** — Professional Bank of India branded reports with risk score, verdict, threats, and recommended actions
- **React Dashboard** — Drag and drop APK upload with live progress, collapsible source code findings, scan history

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────┐
│                   React Frontend                     │
│         Vite + Axios  |  localhost:5173              │
└──────────────────────┬──────────────────────────────┘
                       │ POST /analyze
┌──────────────────────▼──────────────────────────────┐
│                 FastAPI Backend                      │
│                  localhost:8080                      │
│                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌────────────┐ │
│  │  VirusTotal │  │  MobSF API   │  │  OpenAI    │ │
│  │   v3 API    │  │  localhost   │  │  GPT-4o-   │ │
│  │             │  │    :8000     │  │   mini     │ │
│  └─────────────┘  └──────────────┘  └────────────┘ │
└─────────────────────────────────────────────────────┘
```

---

## 🧠 The Intelligence Pipeline

### Why not scan all files?

A typical APK decompiles to 100+ Java files. Sending all of them to an LLM would cost a fortune and take forever. Instead the system uses a 3-layer targeting strategy:

**Layer 1 — Manifest Analysis**
The `AndroidManifest.xml` cannot be obfuscated — Android needs to read it. It declares every component the app registers. The system extracts only `services` and `receivers` — the components that run silently in the background without user interaction.

**Layer 2 — Keyword Context Extraction**
Rather than sending entire source files (some are 300,000+ chars), Python scans the full file locally for 30+ suspicious API calls (`getLastKnownLocation`, `SmsManager`, `AudioRecord`, `VpnService`, etc.) and extracts only the 15 lines around each hit.

**Layer 3 — LLM Analysis**
Only the extracted suspicious context goes to GPT-4o-mini — with MobSF's finding as additional context. The model explains exactly what the code does, what data it steals, and rates severity as CRITICAL/HIGH/MEDIUM/LOW.

**Result:** 107 files → 16 targeted → ~2000 chars sent per file instead of 300,000

---

## 📊 Sample Analysis Output

Analyzing a fake Lazada app (actual RAT):

```
App     : Lazada
Package : acoustic.implementing.used  ← package mismatch = fraud signal
Verdict : MALICIOUS
Score   : 94/100

Files scanned  : 16
Total findings : 29
  🔴 CRITICAL  : 4
  🟠 HIGH      : 20

Key findings:
  🔴 [CRITICAL] sendSMS — Sends SMS to all contacts without consent
  🔴 [CRITICAL] onLocationChanged — Streams GPS coordinates to C2 server
  🟠 [HIGH]     CameraHandler — Silent camera capture via hidden SurfaceView
  🟠 [HIGH]     KeyboardService — Keylogger under cover of sound effects
  🟠 [HIGH]     BootReceiver — Persists across device restarts
  🟠 [HIGH]     FirewallServices — VPN hijack for traffic interception
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React 19, Vite, Axios |
| Backend | FastAPI, Python 3.11, Uvicorn |
| Static Analysis | MobSF (Mobile Security Framework) |
| Threat Intel | VirusTotal API v3 |
| AI Analysis | OpenAI GPT-4o-mini |
| PDF Generation | ReportLab |
| Containerization | Docker, Docker Compose |

---

## ⚡ Quick Start

### Prerequisites
- Docker and Docker Compose
- OpenAI API key
- VirusTotal API key

### 1. Clone the repo
```bash
git clone https://github.com/YOUR_USERNAME/apk-fraud-analyzer.git
cd apk-fraud-analyzer
```

### 2. Configure environment
```bash
cp .env.example .env
# Edit .env and add your API keys
```

```env
OPENAI_API_KEY=your_openai_key_here
VT_API_KEY=your_virustotal_key_here
```

### 3. Start everything
```bash
docker-compose up --build
```

This starts MobSF, waits for it to be healthy, auto-reads the MobSF API key from the shared volume, starts the backend, then the frontend. No manual key copying needed.

### 4. Open the dashboard
```
http://localhost:3000
```

Drop any APK file and watch the analysis run.

---

## 📁 Project Structure

```
apk-fraud-analyzer/
├── backend/
│   ├── main.py          # FastAPI server, /analyze endpoint
│   ├── analyze.py       # MobSF + VT + AI analysis pipeline
│   ├── config.py        # Settings with auto MobSF key fetch
│   ├── pdf_report.py    # ReportLab PDF generation
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   └── App.jsx      # React dashboard with collapsible findings
│   ├── Dockerfile
│   └── nginx.conf
├── docker-compose.yml   # One command to run everything
├── requirements.txt
├── .env.example
└── README.md
```

---

## 🔌 API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/analyze` | Upload APK for analysis |
| GET | `/result/{job_id}` | Get analysis result |
| GET | `/report/{job_id}` | Download PDF report |
| GET | `/jobs` | List all scan jobs |

---

## 🔒 Security Design

- API keys stored in `.env` — never hardcoded, never committed
- MobSF key auto-fetched from container secret file in production
- `.gitignore` excludes `.env`, APK samples, uploaded files, and generated reports
- CORS configured on FastAPI backend
- File type validation — only `.apk` files accepted

---

## 📈 Why This Matters

Mobile banking fraud is one of the fastest growing threats in India. Attackers disguise RATs as legitimate banking and shopping apps and distribute them through WhatsApp and third-party stores. Traditional antivirus misses obfuscated malware because it relies on signature matching.

This system combines:
- **MobSF** for structural analysis that can't be fooled by obfuscation
- **VirusTotal** for known threat correlation
- **LLMs** for semantic understanding of what obfuscated code actually does

The result is a system that caught a full RAT with camera capture, keylogging, GPS tracking, SMS interception, screen recording, and VPN traffic hijacking — all disguised as a Lazada shopping app.

---

## 🎓 Academic Context

This project was developed as a Bachelor of Engineering final year project demonstrating practical application of:

- Android application security and reverse engineering
- Static malware analysis techniques
- Large Language Model integration for security automation
- RESTful API design and containerization
- Cyber threat intelligence pipelines

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">
Built for Bank of India Cyber Security Division
</div>
