# 🛡️ DevSecOps Vulnerability Scanner & AI Advisor

An automated DevSecOps platform that performs multi-engine security scans on public GitHub repositories and provides developer-friendly remediation advice powered by **Google Gemini AI**.

---

## 🚀 Features

- **Static Application Security Testing (SAST):** Scans Python codebases for common vulnerabilities using **Bandit**.
- **Secret & Credential Scanning:** Detects exposed API keys, tokens, and passwords using **Gitleaks**.
- **Software Composition Analysis (SCA):** Audits dependencies for known CVEs using **Trivy**.
- **Container Security:** Scans Dockerfiles for misconfigurations and security risks using **Trivy**.
- **🤖 AI-Powered Remediation:** Generates tailored fix instructions, safe corrected code snippets, and verification steps using Google's Gemini models with automated failover and backoff.
- **Interactive UI & Scan History:** Built with Streamlit — includes metrics overview, severity filtering, search, and 1-click historical scan retrieval.
- **RESTful API:** Robust FastAPI backend with JWT authentication and PostgreSQL persistence.

---

## 🏗️ Architecture

```text
┌─────────────────────────┐         ┌─────────────────────────┐
│   Streamlit Frontend    │ ◄─────► │     FastAPI Backend     │
│  (Port 8501 / Web UI)   │  HTTP   │       (Port 8001)       │
└─────────────────────────┘         └────────────┬────────────┘
                                                 │
            ┌────────────────────────────────────┼────────────────────────────────────┐
            ▼                                    ▼                                    ▼
┌─────────────────────────┐          ┌─────────────────────────┐          ┌─────────────────────────┐
│  Security Scanners      │          │   PostgreSQL Database   │          │     Gemini AI Engine    │
│  • Bandit (SAST)        │          │   • Users & Auth        │          │  • Fix Explanation      │
│  • Gitleaks (Secrets)   │          │   • Scans & History     │          │  • Corrected Code       │
│  • Trivy (Deps & Docker)│          │   • Vulnerability Data  │          │  • Verification Steps   │
└─────────────────────────┘          └─────────────────────────┘          └─────────────────────────┘
```

---

## 📋 Prerequisites

- **Python 3.10+** (Python 3.11 / 3.12 / 3.14 supported)
- **PostgreSQL** database server
- **External Scanning CLI Tools:**
  - `git`
  - `gitleaks`
  - `trivy`
- **Google Gemini API Key** (obtain from [Google AI Studio](https://aistudio.google.com/))

---

## ⚙️ Installation & Setup

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/devsecops-scanner.git
cd devsecops-scanner
```

### 2. Set Up Virtual Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables
Copy `.env.example` to `.env` and fill in your details:
```bash
cp .env.example .env
```

Edit `.env`:
```ini
DATABASE_URL=postgresql://postgres:your_password@localhost:5432/devsecops_scanner
SECRET_KEY=your_secure_random_jwt_secret_key
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite
```

### 5. Initialize the Database
Ensure your PostgreSQL server is running and run the table creation script:
```bash
PYTHONPATH=. python backend/create_tables.py
```

---

## 🏃 Running the Application

### 1. Start the FastAPI Backend
```bash
source .venv/bin/activate
uvicorn backend.main:app --reload --port 8001
```
The API and OpenAPI interactive documentation will be available at:
- **API Docs:** `http://127.0.0.1:8001/docs`

### 2. Start the Streamlit Dashboard (In a new terminal)
```bash
source .venv/bin/activate
streamlit run frontend/dashboard.py
```
Open your browser at `http://localhost:8501`.

---

## 🧪 Running Tests

Run the test suite to verify scanners and the AI service:
```bash
# Test Secret Redactor
PYTHONPATH=. python backend/test_redactor.py

# Test Security Scanners & Normalizer
PYTHONPATH=. python backend/test_normalizer.py

# Test Gemini AI Integration
PYTHONPATH=. python backend/test_gemini.py
```

---

## 🔒 Security Measures

- **Secret Redaction:** Redacts credentials and API tokens from findings before sending payloads to LLMs.
- **Failover & Resilience:** Automatic retry with backoff and graceful fallback across active Gemini models (`gemini-3.5-flash-lite`, `gemini-3.5-flash`, `gemini-3.8-flash`).
- **Scoped User Access:** JWT-protected scan records ensuring users only access their own scans.

---

## 📄 License

This project is licensed under the MIT License.
