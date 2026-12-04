# 🛡️ PhishLens — Link, QR Code & Email Safety Checker

**PhishLens** is a Python-based security triage web application that inspects suspicious website links, QR codes hidden inside images, PDFs, or camera captures, and saved `.eml` email files before a user interacts with them.

> **Live Demo:** `> **Live Demo:** https://phishlens-sec.streamlit.app`

---

## 🎯 Why I Built This
Traditional text-based email filters often miss **quishing (QR phishing)** attacks where malicious URLs are embedded inside QR images or PDF attachments to bypass link scanners. PhishLens extracts hidden payloads from documents and emails, unmasks shortened redirects safely, and scores threats using heuristic rules and live malware intelligence.

---

## ✨ Core Capabilities

* **🔗 Deep URL Inspection & Redirect Unmasking:** Follows shortened links (`bit.ly`, `tinyurl`, etc.) using safe HTTP `HEAD` requests to reveal the true destination without downloading remote webpage payloads.
* **🌐 Domain & Infrastructure Analysis:** Queries WHOIS records to flag newly registered domains (`< 30 days`), raw IP-address hosts, and high-abuse top-level domains (`.xyz`, `.top`, `.click`, `.tk`, etc.).
* **🎭 Brand Impersonation Detection:** Uses sequence similarity and keyword/subdomain matching to detect typosquatted domains (e.g., `paypa1.com`) and deceptive subdomains (e.g., `paypal.com.verify-login.xyz`).
* **📷 Multi-Source QR Extraction:** Decodes QR codes from uploaded `PNG`/`JPG` screenshots, multi-page `PDF` documents rendered in memory via PyMuPDF, and live device camera snapshots.
* **📧 Email (`.eml`) Header & Attachment Triage:** Parses raw email files to flag `SPF`/`DKIM`/`DMARC` authentication failures and automatically scans embedded links, image attachments, and PDF attachments for hidden QR payloads.
* **☣️ Live Threat Intelligence (URLhaus):** Supports optional integration with the [abuse.ch URLhaus API](https://urlhaus.abuse.ch/) via a masked sidebar input (preventing credential leaks in source control).
* **📜 Persistent Scan History & CSV Export:** Logs scan verdicts, risk scores, and timestamps to a local SQLite database with one-click CSV export for audit reporting.

---

## ⚙️ How Risk Scoring Works

Every extracted URL is evaluated on a **0–100 risk scale** across multiple independent checks:

| Detection Signal | Risk Points | Rationale |
| :--- | :---: | :--- |
| **URLhaus Malware Match** | `+70` | Confirmed active malware distribution URL reported by security researchers |
| **Brand Impersonation** | `+45` | Lookalike spelling or fake brand subdomain mimicking trusted services |
| **Raw IP Address Host** | `+40` | Direct IP URLs bypass domain registration accountability |
| **Newly Registered Domain (`< 30 days`)** | `+40` | Throwaway domains spun up specifically for short-lived phishing campaigns |
| **High-Abuse TLD** | `+20` | Domain extensions disproportionately used in automated scam campaigns |
| **Hidden Redirect / Unencrypted HTTP** | `+15` each | Masks final destination or lacks transport encryption |
| **Young Domain (`30–89 days`)** | `+15` | Recently registered domain warranting elevated caution |

* **Verdict Thresholds:** `0–24` = **SAFE** | `25–59` = **SUSPICIOUS** | `60–100` = **DANGEROUS**

---

## 🛠️ Tech Stack & Project Structure

* **Frontend & State:** Streamlit (`st.status`, `st.session_state`, `st.camera_input`)
* **Security & Parsing:** `requests`, `python-whois`, `difflib`, Python `email` (stdlib)
* **Computer Vision & PDF Rendering:** OpenCV (`opencv-python-headless`), PyMuPDF (`pymupdf`), NumPy
* **Storage:** SQLite (`sqlite3`)

```text
phishlens/
├── .streamlit/
│   └── config.toml        # Custom dark console theme & minimal toolbar config
├── samples/               # Safe test QR codes & sample .eml file for verification
├── app.py                 # Streamlit dashboard UI and session state management
├── scanner.py             # URL heuristics, WHOIS, QR/PDF decoding, & .eml parser
├── database.py            # SQLite persistence layer and audit log queries
├── requirements.txt       # Cloud-compatible Python dependencies
├── .gitignore             # Excludes local virtual environments and .db files
└── README.md

---

## 🚀 Run Locally

1. **Clone the repository:**
   ```bash
   git clone https://github.com/SARTHAKx07/phishlens.git
   cd phishlens
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # macOS/Linux:
   source venv/bin/activate
   ```

3. **Install dependencies and launch the app:**
   ```bash
   pip install -r requirements.txt
   streamlit run app.py
   ```

4. **Test immediately:** Use the sample scam URLs in the app sidebar or upload the test files located in the `samples/` directory.

---

## ⚠️ Security Design & Known Limitations

* **Zero Credential Exposure:** The optional URLhaus API key is entered at runtime via a masked UI field and never stored in code or environment files committed to Git.
* **No Client-Side JS Execution:** Link inspection uses static HTTP `HEAD` requests for safety and speed, meaning multi-stage redirects triggered solely by browser JavaScript are not executed.
* **WHOIS Registry Limits:** Certain country-code TLDs restrict public creation dates, in which case domain age is marked `Unknown` (`+10` fallback score).
* **Ephemeral Cloud Storage:** On free Streamlit Community Cloud instances, the local SQLite database resets when the container sleeps; use the **Export History to CSV** button to retain logs permanently.
