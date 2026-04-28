# 🔐 Secret Management Platform

AI-powered security pipeline that performs **end-to-end secret detection, analysis, and risk scoring** across source code repositories.

---

## 🚀 Overview

This project implements a **9-step security pipeline** designed to automate the full lifecycle of secret management and misconfiguration detection.

The system dynamically analyzes repository structure and **activates relevant security scanners based on context**. For example:

* Microservice / application code → Secret scanning (Gitleaks, Trufflehog)
* Infrastructure-as-Code (IaC) → Misconfiguration scanning (Checkov, KICS)

All findings are **normalized, deduplicated, and enriched using AI**, enabling accurate and context-aware risk analysis.

---

## 🧠 Key Capabilities

* 🔍 **Multi-tool scanning**

  * Gitleaks
  * Trufflehog
  * Checkov
  * KICS

* ⚙️ **Dynamic pipeline execution**

  * Automatically detects repo context (code, IaC, Docker, etc.)
  * Activates only relevant tools (no unnecessary scans)

* 🧩 **Normalization & Deduplication**

  * Merges outputs from different tools
  * Identifies duplicate findings across scanners
  * Increases confidence for multi-tool detections

* 🤖 **AI-powered risk analysis**

  * Context-aware classification of findings
  * Converts raw findings into actionable security insights
  * Reduces false positives significantly

* 📊 **Unified Risk Scoring**

  * Aggregates all findings into a **single security score (0–100)**
  * Provides severity distribution (critical / high / medium / low)

* 📜 **Policy as Code Engine**

  * Automatically evaluates findings
  * Produces:

    * ✅ PASS
    * ⚠️ WARN
    * ❌ FAIL

* 📈 **Drift Detection**

  * Tracks historical scores
  * Detects risk increase/decrease over time

* 📄 **Automated Reporting**

  * JSON output
  * PDF report generation

---

## 🔄 9-Step Security Pipeline

1. **Clone Repository**
2. **Context Detection (code / IaC / Docker)**
3. **Dynamic Tool Selection**
4. **Secret & IaC Scanning**
5. **Normalization**
6. **Deduplication**
7. **AI-based Risk Analysis**
8. **Risk Scoring**
9. **Policy Evaluation (PASS / WARN / FAIL)**

---

## 🏗️ Architecture

```
Repository
   ↓
Scanner Layer (Gitleaks / Trufflehog / Checkov / KICS)
   ↓
Normalization & Deduplication
   ↓
AI Risk Engine
   ↓
Scoring Engine
   ↓
Policy-as-Code
   ↓
Final Report (JSON + PDF)
```

---

## 🛠️ Tech Stack

* **Backend:** FastAPI
* **AI Integration:** OpenAI API
* **Security Tools:** Gitleaks, Trufflehog, Checkov, KICS
* **Reporting:** ReportLab (PDF)
* **Frontend:** React

---

## ▶️ Getting Started

### Backend

```bash
pip install -r requirements.txt
python main.py
```

---

### Frontend

```bash
cd frontend
npm install
npm start
```

---

## 📡 API Endpoints

* `POST /scan` → Start scan
* `GET /status/{repo}` → Scan progress
* `GET /latest/{repo}` → Latest result
* `GET /report/{repo}` → Download PDF report

---

## 🔐 Security Note

* Secrets are detected but should **never be exposed or sent externally in full form**
* `.env` files are excluded from version control
* Sensitive data handling should be masked in production environments

---

## 📦 Roadmap

* [ ] Docker containerization
* [ ] Docker Hub release
* [ ] CI/CD integration
* [ ] Advanced policy engine
* [ ] Multi-repo orchestration

---

## 🎯 Vision

This project aims to transform traditional security scanning into an **AI-driven decision system**, where:

* Tools are orchestrated automatically
* Findings are interpreted intelligently
* Security decisions are generated without manual effort

---

## 👤 Author

Developed by a cybersecurity engineer focused on:

* Application Security
* Vulnerability Management
* AI-driven Security Automation

---

⭐ If you find this project useful, consider giving it a star!

