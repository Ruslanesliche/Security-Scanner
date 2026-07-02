# 🛡️ Security Scanner

A Python-based web security scanner that performs basic security assessments of websites.

## ✨ Features

- 🔒 HTTPS check
- 📜 SSL certificate validation
- 🛡️ Security Headers analysis
- 🌐 CORS analysis
- 🍪 Cookie security inspection
- 🔄 HTTP → HTTPS redirect check
- 📁 robots.txt
- 📁 sitemap.xml
- 📁 security.txt
- 🖥️ Server information
- ⚡ Response time
- 📦 Page size
- 📊 Security Score
- 📄 TXT Report
- 🌐 HTML Report
- 📂 JSON Report

## Technologies

- Python 3
- Requests
- Colorama

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python scanner.py
```

Example:

```
Enter website URL:
https://example.com
```

## Sample Output

```
Security Score: 75/100

HTTPS ✔

SSL ✔

Security Headers ✔

CORS ✔
```

## Reports

The scanner automatically generates:

- HTML Report
- JSON Report
- TXT Report

inside the `reports/` folder.

## Project Structure

```
SecurityScanner/
│
├── scanner.py
├── requirements.txt
├── README.md
├── LICENSE
└── reports/
```

## Future Improvements

- PDF reports
- GUI
- Multi-thread scanning
- CVE lookup
- Technology detection
- OWASP Top 10 checks