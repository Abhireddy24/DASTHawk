# 🦅 DASTHawk v3 – Dynamic Application Security Testing Scanner

<p align="center">
  <img src="assets/dasthawk-banner.png" alt="DASTHawk Banner" width="100%">
</p>

<h3 align="center">🔐 Scan. Detect. Secure.</h3>

<p align="center">
  A Python-based Dynamic Application Security Testing (DAST) tool designed to identify common web application vulnerabilities through automated security testing.
</p>

<p align="center">
  ![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
  ![Flask](https://img.shields.io/badge/Flask-Framework-black)
  ![Security](https://img.shields.io/badge/Domain-Cybersecurity-purple)
  ![Status](https://img.shields.io/badge/Version-3.0-success)
  ![License](https://img.shields.io/badge/License-MIT-green)
</p>

---

## 📌 Project Overview

DASTHawk v3 is a web-based security scanning application developed using Python and Flask.

It dynamically scans web applications to identify potential security vulnerabilities by crawling pages, analyzing forms and URL parameters, and executing automated security checks.

The scanner provides real-time scan progress and security findings through a user-friendly web interface.

## 🚀 Key Features

- 🔍 Automated website crawling
- 🛡️ SQL Injection detection
- 🌐 Cross-Site Scripting (XSS) detection
- 🔗 Server-Side Request Forgery (SSRF) checks
- 🔐 Insecure Direct Object Reference (IDOR) checks
- ⚙️ Business Logic vulnerability checks
- 📋 HTTP Security Header analysis
- 📊 Real-time scanning progress
- 📄 Security report generation
- 🖥️ Interactive web interface

## 🧪 Vulnerabilities Tested

| Vulnerability | Description |
|---|---|
| SQL Injection | Identifies potentially unsafe SQL input handling |
| XSS | Checks for reflected executable script injection |
| SSRF | Tests URL-related inputs for SSRF indicators |
| IDOR | Checks object references for access-control weaknesses |
| Business Logic | Tests sensitive business-related parameters |
| Security Headers | Checks HTTP security header configuration |

## 🏗️ System Architecture

```text
             USER
               |
               v
       Flask Web Interface
               |
               v
         Scan API
               |
               v
          Scan Engine
               |
       +-------+-------+
       |               |
       v               v
   Web Crawler     Task Builder
       |               |
       +-------+-------+
               |
               v
       Vulnerability Checks
               |
       +-------+-------+
       |       |       |
       v       v       v
      SQLi    XSS    SSRF
       |
       +---- IDOR
       |
       +---- Business Logic
       |
       +---- Security Headers
               |
               v
        Findings Collection
               |
               v
        Report Generation
               |
               v
          Final Results
```

## ⚙️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Flask | Backend web framework |
| Flask-CORS | Cross-origin resource support |
| Requests | HTTP communication |
| BeautifulSoup4 | HTML parsing and crawling |
| HTML | Frontend structure |
| CSS | Frontend styling |
| JavaScript | Frontend interaction |
| Server-Sent Events | Real-time scan updates |

## 📂 Project Structure

```text
DASTHawk/
│
├── app.py
│
├── requirements.txt
│
├── README.md
│
├── assets/
│   └── dasthawk-banner.png
│
├── scanner/
│   ├── __init__.py
│   ├── engine.py
│   ├── checks.py
│   └── report.py
│
└── templates/
    └── index.html
```

## 💻 Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/DASTHawk.git
```

### 2. Navigate to the project directory

```bash
cd DASTHawk
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the application

```bash
python app.py
```

### 7. Open in your browser

```text
http://localhost:5000
```

## 🔄 How It Works

1. **Target Input:** Enter the authorized web application URL.
2. **Website Crawling:** The scanner discovers pages, forms, and URL parameters.
3. **Task Generation:** The engine prepares vulnerability testing tasks.
4. **Security Testing:** Enabled checks execute against discovered inputs.
5. **Finding Detection:** Potential vulnerabilities are collected and deduplicated.
6. **Report Generation:** Findings are formatted into a security report.
7. **Results Display:** Scan progress and findings are displayed in the web interface.

## 🔌 API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | Load web interface |
| POST | `/api/scan/start` | Start security scan |
| GET | `/api/scan/stream/<sid>` | Receive real-time scan updates |
| POST | `/api/report` | Generate security report |

## 🎯 Project Objectives

- Understand Dynamic Application Security Testing.
- Learn automated web application vulnerability detection.
- Understand HTTP requests and responses.
- Explore common web security weaknesses.
- Build practical cybersecurity automation skills.
- Generate security findings and reports.

## 🔮 Future Enhancements

- OWASP Top 10 coverage expansion
- Authentication-aware scanning
- PDF report generation
- Advanced vulnerability verification
- Improved false-positive reduction
- Docker-based deployment
- Scan history and dashboard

## ⚠️ Disclaimer

DASTHawk is intended strictly for educational purposes and authorized security testing.

Only scan websites and applications that you own or have explicit permission to test. Unauthorized security scanning may violate laws and service agreements.

This project is an educational tool and is not a replacement for a professional security assessment.

## 👨‍💻 Author

**Bedadala Abhitheswar Reddy**

🎓 B.Tech – Computer Science and Engineering

🔗 GitHub: [Abhireddy24](https://github.com/Abhireddy24)

🔗 LinkedIn: [Connect with me](https://linkedin.com/in/abhitheswar-reddy-bedadala-751641334)

---

<p align="center">
  <b>🦅 DASTHawk v3 – Scan. Detect. Secure.</b>
  <br>
  Built with Python ❤️ for Cybersecurity
</p>
