import requests
import ssl
import socket
import json
import os
import time
from datetime import datetime
from urllib.parse import urlparse
from email.utils import parsedate_to_datetime
from colorama import Fore, init

init(autoreset=True)

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

SQL_PAYLOADS = [
    "'",
    '"',
    "' OR '1'='1",
    '" OR "1"="1',
]

SQL_ERRORS = [
    "sql syntax",
    "mysql",
    "postgresql",
    "sqlite",
    "odbc",
    "database error",
    "syntax error",
    "sql error",
    "you have an error in your sql syntax",
]


def normalize_url(url):
    if not url.startswith(("http://", "https://")):
        return "https://" + url
    return url


def get_domain(url):
    return urlparse(url).netloc


def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                expiry = cert.get("notAfter")

                days_left = None
                try:
                    expiry_date = parsedate_to_datetime(expiry).replace(tzinfo=None)
                    days_left = (expiry_date - datetime.utcnow()).days
                except Exception:
                    pass

                return {
                    "valid": True,
                    "expires": expiry,
                    "days_left": days_left,
                }
    except Exception as e:
        return {
            "valid": False,
            "expires": str(e),
            "days_left": None,
        }


def check_file(url, path):
    try:
        response = requests.get(url.rstrip("/") + path, timeout=5)
        return response.status_code == 200
    except requests.RequestException:
        return False


def check_http_to_https(url):
    try:
        parsed = urlparse(url)
        http_url = "http://" + parsed.netloc + parsed.path
        response = requests.get(http_url, timeout=8, allow_redirects=True)
        return response.url.startswith("https://")
    except requests.RequestException:
        return False


def analyze_cookies(response):
    cookies = []

    for cookie in response.cookies:
        cookie_text = str(cookie)

        cookies.append({
            "name": cookie.name,
            "secure": cookie.secure,
            "httponly": "HttpOnly" in cookie_text,
            "samesite": "SameSite" in cookie_text,
        })

    return cookies


def analyze_cors(headers):
    origin = headers.get("Access-Control-Allow-Origin")

    if origin == "*":
        return {
            "enabled": True,
            "value": origin,
            "risk": "High",
            "message": "Wildcard CORS is enabled.",
        }

    if origin:
        return {
            "enabled": True,
            "value": origin,
            "risk": "Medium",
            "message": "CORS is enabled.",
        }

    return {
        "enabled": False,
        "value": None,
        "risk": "Low",
        "message": "CORS header not found.",
    }


def check_sql_injection(url):
    parsed = urlparse(url)

    if not parsed.query:
        return {
            "tested": False,
            "vulnerable": False,
            "message": "No URL parameters found. Example: https://site.com/page?id=1",
            "results": [],
        }

    test_results = []

    for payload in SQL_PAYLOADS:
        test_url = url + payload

        try:
            response = requests.get(test_url, timeout=7)
            body = response.text.lower()
            found_error = any(error in body for error in SQL_ERRORS)

            result = {
                "payload": payload,
                "status_code": response.status_code,
                "error_detected": found_error,
            }

            test_results.append(result)

            if found_error:
                return {
                    "tested": True,
                    "vulnerable": True,
                    "message": "Possible SQL Injection vulnerability detected by SQL error message.",
                    "results": test_results,
                }

        except requests.RequestException:
            continue

    return {
        "tested": True,
        "vulnerable": False,
        "message": "No obvious SQL error detected.",
        "results": test_results,
    }


def calculate_score(data):
    score = 0

    if data["https"]:
        score += 15
    if data["ssl"]["valid"]:
        score += 15
    if data["http_to_https"]:
        score += 10

    for exists in data["headers"].values():
        if exists:
            score += 5

    if data["server_headers"]["x_powered_by"] is None:
        score += 5

    if data["cors"]["risk"] != "High":
        score += 5

    if data["ssl"]["days_left"] is not None and data["ssl"]["days_left"] > 30:
        score += 5

    if not data["sql_injection"]["vulnerable"]:
        score += 5

    return min(score, 100)


def risk_level(score):
    if score >= 80:
        return "Good"
    if score >= 50:
        return "Medium"
    return "Weak"


def save_reports(data):
    os.makedirs("reports", exist_ok=True)

    filename = datetime.now().strftime("report_%Y-%m-%d_%H-%M-%S")
    txt_path = f"reports/{filename}.txt"
    json_path = f"reports/{filename}.json"
    html_path = f"reports/{filename}.html"

    save_txt_report(data, txt_path)
    save_json_report(data, json_path)
    save_html_report(data, html_path)

    print("\n📄 Reports saved:")
    print(f"- {txt_path}")
    print(f"- {json_path}")
    print(f"- {html_path}")


def save_txt_report(data, path):
    with open(path, "w", encoding="utf-8") as file:
        file.write("SECURITY SCAN REPORT\n")
        file.write("=" * 45 + "\n\n")

        file.write(f"Target: {data['target']}\n")
        file.write(f"Final URL: {data['final_url']}\n")
        file.write(f"Date: {data['date']}\n\n")

        file.write("General:\n")
        file.write(f"- Status Code: {data['status_code']}\n")
        file.write(f"- Response Time: {data['response_time']} sec\n")
        file.write(f"- Page Size: {data['page_size_kb']} KB\n")
        file.write(f"- HTTPS: {'OK' if data['https'] else 'MISSING'}\n")
        file.write(f"- HTTP to HTTPS Redirect: {'OK' if data['http_to_https'] else 'MISSING'}\n")
        file.write(f"- SSL: {'VALID' if data['ssl']['valid'] else 'INVALID'}\n")
        file.write(f"- SSL Expiry: {data['ssl']['expires']}\n")
        file.write(f"- SSL Days Left: {data['ssl']['days_left']}\n\n")

        file.write("Server Info:\n")
        file.write(f"- Server: {data['server_headers']['server']}\n")
        file.write(f"- X-Powered-By: {data['server_headers']['x_powered_by']}\n\n")

        file.write("Security Headers:\n")
        for header, exists in data["headers"].items():
            file.write(f"- {header}: {'OK' if exists else 'MISSING'}\n")

        file.write("\nCORS:\n")
        file.write(f"- Enabled: {data['cors']['enabled']}\n")
        file.write(f"- Value: {data['cors']['value']}\n")
        file.write(f"- Risk: {data['cors']['risk']}\n\n")

        file.write("SQL Injection:\n")
        file.write(f"- Tested: {data['sql_injection']['tested']}\n")
        file.write(f"- Possible Vulnerability: {data['sql_injection']['vulnerable']}\n")
        file.write(f"- Message: {data['sql_injection']['message']}\n\n")

        file.write("Cookies:\n")
        if data["cookies"]:
            for cookie in data["cookies"]:
                file.write(
                    f"- {cookie['name']}: "
                    f"Secure={cookie['secure']}, "
                    f"HttpOnly={cookie['httponly']}, "
                    f"SameSite={cookie['samesite']}\n"
                )
        else:
            file.write("- No cookies found\n")

        file.write("\nPublic Files:\n")
        for filename, exists in data["files"].items():
            file.write(f"- {filename}: {'FOUND' if exists else 'NOT FOUND'}\n")

        file.write(f"\nScore: {data['score']}/100\n")
        file.write(f"Risk Level: {data['risk']}\n")


def save_json_report(data, path):
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)


def html_status(status):
    return "ok" if status else "bad"


def save_html_report(data, path):
    header_rows = ""
    for header, exists in data["headers"].items():
        header_rows += f"""
        <tr>
            <td>{header}</td>
            <td class="{html_status(exists)}">{'OK' if exists else 'MISSING'}</td>
        </tr>
        """

    file_rows = ""
    for filename, exists in data["files"].items():
        file_rows += f"""
        <tr>
            <td>{filename}</td>
            <td class="{html_status(exists)}">{'FOUND' if exists else 'NOT FOUND'}</td>
        </tr>
        """

    cookie_rows = ""
    if data["cookies"]:
        for cookie in data["cookies"]:
            cookie_rows += f"""
            <tr>
                <td>{cookie['name']}</td>
                <td class="{html_status(cookie['secure'])}">{cookie['secure']}</td>
                <td class="{html_status(cookie['httponly'])}">{cookie['httponly']}</td>
                <td class="{html_status(cookie['samesite'])}">{cookie['samesite']}</td>
            </tr>
            """
    else:
        cookie_rows = """
        <tr>
            <td colspan="4">No cookies found</td>
        </tr>
        """

    recommendations = generate_recommendations(data)

    html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Scan Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #f4f6f8;
            padding: 30px;
        }}
        .container {{
            max-width: 1000px;
            margin: auto;
            background: white;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 0 15px rgba(0,0,0,0.1);
        }}
        h1, h2 {{
            color: #222;
        }}
        .score {{
            font-size: 36px;
            font-weight: bold;
            margin: 20px 0;
        }}
        .good {{ color: green; }}
        .medium {{ color: orange; }}
        .weak {{ color: red; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
            margin-bottom: 25px;
        }}
        th, td {{
            padding: 12px;
            border-bottom: 1px solid #ddd;
            text-align: left;
        }}
        .ok {{
            color: green;
            font-weight: bold;
        }}
        .bad {{
            color: red;
            font-weight: bold;
        }}
        .box {{
            background: #f9f9f9;
            padding: 15px;
            border-radius: 8px;
            margin-top: 20px;
        }}
    </style>
</head>
<body>
<div class="container">
    <h1>Security Scan Report</h1>

    <p><b>Target:</b> {data['target']}</p>
    <p><b>Final URL:</b> {data['final_url']}</p>
    <p><b>Date:</b> {data['date']}</p>

    <div class="score {data['risk'].lower()}">
        Score: {data['score']}/100 — {data['risk']}
    </div>

    <div class="box">
        <p><b>Status Code:</b> {data['status_code']}</p>
        <p><b>Response Time:</b> {data['response_time']} sec</p>
        <p><b>Page Size:</b> {data['page_size_kb']} KB</p>
        <p><b>HTTPS:</b> {'OK' if data['https'] else 'Missing'}</p>
        <p><b>HTTP → HTTPS Redirect:</b> {'OK' if data['http_to_https'] else 'Missing'}</p>
        <p><b>SSL Certificate:</b> {'Valid' if data['ssl']['valid'] else 'Invalid'}</p>
        <p><b>SSL Expiry:</b> {data['ssl']['expires']}</p>
        <p><b>SSL Days Left:</b> {data['ssl']['days_left']}</p>
    </div>

    <h2>Server Info</h2>
    <table>
        <tr><th>Header</th><th>Value</th></tr>
        <tr><td>Server</td><td>{data['server_headers']['server']}</td></tr>
        <tr><td>X-Powered-By</td><td>{data['server_headers']['x_powered_by']}</td></tr>
    </table>

    <h2>Security Headers</h2>
    <table>
        <tr><th>Header</th><th>Status</th></tr>
        {header_rows}
    </table>

    <h2>CORS</h2>
    <table>
        <tr><th>Check</th><th>Value</th></tr>
        <tr><td>Enabled</td><td>{data['cors']['enabled']}</td></tr>
        <tr><td>Value</td><td>{data['cors']['value']}</td></tr>
        <tr><td>Risk</td><td>{data['cors']['risk']}</td></tr>
        <tr><td>Message</td><td>{data['cors']['message']}</td></tr>
    </table>

    <h2>SQL Injection Check</h2>
    <table>
        <tr><th>Check</th><th>Result</th></tr>
        <tr><td>Tested</td><td>{data['sql_injection']['tested']}</td></tr>
        <tr><td>Possible Vulnerability</td><td>{data['sql_injection']['vulnerable']}</td></tr>
        <tr><td>Message</td><td>{data['sql_injection']['message']}</td></tr>
    </table>

    <h2>Cookies</h2>
    <table>
        <tr>
            <th>Name</th>
            <th>Secure</th>
            <th>HttpOnly</th>
            <th>SameSite</th>
        </tr>
        {cookie_rows}
    </table>

    <h2>Public Files</h2>
    <table>
        <tr><th>File</th><th>Status</th></tr>
        {file_rows}
    </table>

    <h2>Recommendations</h2>
    <ul>
        {recommendations}
    </ul>
</div>
</body>
</html>
"""

    with open(path, "w", encoding="utf-8") as file:
        file.write(html)


def generate_recommendations(data):
    recommendations = []

    if not data["headers"].get("Content-Security-Policy"):
        recommendations.append("Add Content-Security-Policy to reduce XSS risks.")

    if not data["headers"].get("X-Frame-Options"):
        recommendations.append("Add X-Frame-Options to protect against clickjacking.")

    if not data["headers"].get("Permissions-Policy"):
        recommendations.append("Add Permissions-Policy to limit browser features.")

    if not data["http_to_https"]:
        recommendations.append("Configure automatic HTTP to HTTPS redirect.")

    if data["server_headers"]["x_powered_by"]:
        recommendations.append("Remove X-Powered-By header to reduce technology disclosure.")

    if data["cors"]["risk"] == "High":
        recommendations.append("Avoid wildcard CORS: Access-Control-Allow-Origin: *.")

    if data["sql_injection"]["vulnerable"]:
        recommendations.append("Possible SQL Injection detected. Use prepared statements and parameterized queries.")

    if data["ssl"]["days_left"] is not None and data["ssl"]["days_left"] <= 30:
        recommendations.append("Renew SSL certificate soon.")

    for cookie in data["cookies"]:
        if not cookie["secure"]:
            recommendations.append(f"Set Secure flag for cookie: {cookie['name']}.")
        if not cookie["httponly"]:
            recommendations.append(f"Set HttpOnly flag for cookie: {cookie['name']}.")
        if not cookie["samesite"]:
            recommendations.append(f"Set SameSite flag for cookie: {cookie['name']}.")

    if not data["files"].get("sitemap.xml"):
        recommendations.append("Add sitemap.xml for better site structure and SEO.")

    if not data["files"].get("security.txt"):
        recommendations.append("Add /.well-known/security.txt to provide security contact information.")

    if not recommendations:
        return "<li>No major recommendations. Basic checks look good.</li>"

    return "\n".join(f"<li>{item}</li>" for item in recommendations)


def scan(url):
    url = normalize_url(url)
    domain = get_domain(url)

    print(f"\n🔎 Scanning: {url}\n")

    try:
        start_time = time.time()
        response = requests.get(url, timeout=10, allow_redirects=True)
        response_time = round(time.time() - start_time, 3)
    except requests.RequestException as e:
        print(f"{Fore.RED}❌ Error: {e}")
        return

    headers = {
        header: header in response.headers
        for header in SECURITY_HEADERS
    }

    data = {
        "target": url,
        "final_url": response.url,
        "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "status_code": response.status_code,
        "response_time": response_time,
        "page_size_kb": round(len(response.content) / 1024, 2),
        "https": response.url.startswith("https://"),
        "http_to_https": check_http_to_https(url),
        "ssl": check_ssl(domain),
        "server_headers": {
            "server": response.headers.get("Server"),
            "x_powered_by": response.headers.get("X-Powered-By"),
        },
        "headers": headers,
        "cors": analyze_cors(response.headers),
        "cookies": analyze_cookies(response),
        "sql_injection": check_sql_injection(url),
        "files": {
            "robots.txt": check_file(url, "/robots.txt"),
            "sitemap.xml": check_file(url, "/sitemap.xml"),
            "security.txt": check_file(url, "/.well-known/security.txt"),
        },
    }

    data["score"] = calculate_score(data)
    data["risk"] = risk_level(data["score"])

    print(f"✅ Status Code: {data['status_code']}")
    print(f"⏱ Response Time: {data['response_time']} sec")
    print(f"📦 Page Size: {data['page_size_kb']} KB")
    print(f"{'✅' if data['https'] else '⚠️'} HTTPS")
    print(f"{'✅' if data['http_to_https'] else '⚠️'} HTTP → HTTPS Redirect")
    print(f"{'✅' if data['ssl']['valid'] else '⚠️'} SSL Certificate")

    print("\n🖥 Server Info:")
    print(f"Server: {data['server_headers']['server']}")
    print(f"X-Powered-By: {data['server_headers']['x_powered_by']}")

    print("\n🛡 Security Headers:")
    for header, exists in data["headers"].items():
        print(f"{'✅' if exists else '⚠️'} {header}: {'OK' if exists else 'Missing'}")

    print("\n🌐 CORS:")
    print(f"Enabled: {data['cors']['enabled']}")
    print(f"Value: {data['cors']['value']}")
    print(f"Risk: {data['cors']['risk']}")

    print("\n🧪 SQL Injection:")
    print(f"Tested: {data['sql_injection']['tested']}")
    print(f"Possible Vulnerability: {data['sql_injection']['vulnerable']}")
    print(f"Message: {data['sql_injection']['message']}")

    print("\n🍪 Cookies:")
    if data["cookies"]:
        for cookie in data["cookies"]:
            print(
                f"- {cookie['name']}: "
                f"Secure={cookie['secure']}, "
                f"HttpOnly={cookie['httponly']}, "
                f"SameSite={cookie['samesite']}"
            )
    else:
        print("No cookies found")

    print("\n📁 Public Files:")
    for filename, exists in data["files"].items():
        print(f"{'✅' if exists else '⚠️'} {filename}: {'Found' if exists else 'Not found'}")

    print(f"\n📊 Security Score: {data['score']}/100 — {data['risk']}")

    save_reports(data)


if __name__ == "__main__":
    target = input("Enter website URL: ")
    scan(target)