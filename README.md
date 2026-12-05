# Cyber-Sentinel
# 🛡️ CyberSentinel

**A Pre-Interaction Cybersecurity Risk Assessment Dashboard & Secure File Gateway**  
> *"Scan First. Stay Safe."*

[![Live Demo](https://img.shields.io/badge/Live%20Demo-CyberSentinel-00d4ff?style=for-the-badge)](https://cyber-sentinel-120.preview.emergentagent.com/)
[![Course](https://img.shields.io/badge/Course-MDC--CS--301%20%7C%20MDC--AI--301-7c3aed?style=for-the-badge)](#)
[![Team](https://img.shields.io/badge/Team-CyberNova-0f172a?style=for-the-badge)](#team-cybernova)

---

## 📌 Overview

Everyday users regularly open unknown attachments, download shared files, connect to public Wi-Fi hotspots, scan QR codes, and click unverified links without visibility into potential threats. Traditional security tools often inspect files or webpages only **after** execution or browser rendering.

**CyberSentinel** shifts defense to **pre-interaction**: it analyzes files, Wi-Fi configurations, website URLs, QR payloads, and mediated file transfers *before* the user interacts with them, generating a transparent **0–100 Risk Score**, threat classification, plain-English findings, and recommended actions.

🔗 **Live Prototype:** [https://cyber-sentinel-120.preview.emergentagent.com/](https://cyber-sentinel-120.preview.emergentagent.com/)

---

## ✨ Key Features

### 1. Multi-Vector Pre-Interaction Scanners
* **📁 Static File Scanner:** Computes **SHA-256** cryptographic hashes and inspects file headers, extensions, MIME consistency, macro streams, and structural indicators without executing uploaded files.
* **📶 Wi-Fi Security Scanner:** Audits wireless security protocols (`WPA3`, `WPA2`, `WEP`, `Open`), gateway configuration, and DNS integrity to warn users before performing sensitive transactions on insecure networks.
* **🌐 Website / URL Scanner:** Evaluates HTTPS usage, URL structure, suspicious keywords, high-risk TLDs, and domain indicators without loading the webpage in the user's browser.
* **📷 QR Code Detector:** Decodes URLs or text payloads embedded inside QR code images and evaluates them for phishing or malicious redirection before opening.
* **📊 Unified Risk Dashboard & Reports:** Displays overall security posture, risk distribution charts, searchable/filterable **Risk Reports**, and actionable security recommendations.

### 2. Secure File Gateway (Pre-Delivery Scanning)
* **Sender Upload & Virtual Quarantine:** Senders upload files via drag-and-drop with configurable size limits and recipient identifiers. Files are stored in an isolated, non-public quarantine directory under randomized UUID filenames—never exposed via direct public URLs.
* **Asynchronous Background Scanning:** Automatically computes SHA-256 digests, validates MIME types/extensions, runs static & heuristic checks (plus ClamAV signature scanning when available, or explicitly labeled *Static & Heuristic Only*), and streams live progress updates (`pending` → `scanning` → `completed` / `failed`).
* **Non-Bypassable Policy Enforcement:**
  * `SAFE`: Approves transfer and issues a short-lived, expiring download token for the recipient.
  * `SUSPICIOUS`: Holds the file in quarantine and disables downloading pending administrator review.
  * `DANGEROUS`: Blocks download permanently, locks quarantine, and raises a security alert.
* **Recipient Portal & WhatsApp Link Sharing:** Senders can share a CyberSentinel verification link via WhatsApp (`wa.me`), and recipients inspect the full scan report before downloading verified `SAFE` files. *(CyberSentinel never claims unauthorized interception of encrypted third-party WhatsApp traffic; recipients can also manually upload received attachments for scanning.)*
* **Unified `SECURE TRANSFER` Audit Logs:** Every gateway transfer generates a complete report saved directly in the **Risk Reports** section.

---

## 🧮 Risk Scoring Scale

| Score Range | Risk Classification | Gateway Policy Decision | Recommended Action |
| :--- | :--- | :--- | :--- |
| **0 – 20** | 🟢 Low Risk | `SAFE` | Approved for token-gated download; standard precautions apply. |
| **21 – 40** | 🟡 Low–Moderate Risk | `SAFE` (Monitor) | Approved with advisory notice on minor metadata anomalies. |
| **41 – 60** | 🟠 Moderate Risk | `SUSPICIOUS` | Held in virtual quarantine; requires administrator review. |
| **61 – 80** | 🔴 High Risk | `SUSPICIOUS` / `DANGEROUS` | Quarantined and flagged; avoid interaction until verified. |
| **81 – 100** | 🚨 Critical Risk | `DANGEROUS` | Download blocked; isolate or delete immediately. |

---

## 🛠️ Technology Stack

* **Backend:** Python 3.11+, FastAPI / Flask, Asynchronous Background Workers
* **Frontend:** HTML5, CSS3 (Dark Cybersecurity UI), JavaScript
* **Database & Storage:** SQLite + Isolated Filesystem Virtual Quarantine
* **Security & Analysis:** `hashlib` (SHA-256), MIME/Magic-Byte Inspection, Heuristic Rules, Optional ClamAV Integration

---

## 🚀 Getting Started (Local Setup)

### 1. Clone the Repository
```bash
git clone [https://github.com/adityasangra25107/Cyber-Sentinel.git](https://github.com/adityasangra25107/Cyber-Sentinel.git)
cd Cyber-Sentinel
