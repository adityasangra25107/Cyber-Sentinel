import hashlib
import math
import re
from urllib.parse import urlparse

EICAR_SIG = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

RISKY_EXTENSIONS = {
    "exe", "bat", "cmd", "vbs", "ps1", "scr", "js", "jse", "wsf",
    "msi", "apk", "dll", "com", "pif", "hta", "jar", "sh"
}
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz", "iso"}
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"}

SUSPICIOUS_PATTERNS = [
    (rb"powershell\s+-enc", "Encoded PowerShell execution flag detected"),
    (rb"cmd\.exe\s+/c", "Command shell invocation string found"),
    (rb"CreateObject\("WScript\.Shell"", "VBScript WScript.Shell execution primitive detected"),
    (rb"eval\(base64_decode", "Obfuscated PHP base64 payload detected"),
    (rb"AutoOpen|Document_Open|Workbook_Open", "Office VBA auto-execution macro trigger detected"),
    (rb"<script>.*document\.cookie", "Potential XSS cookie-exfiltration script detected")
]

def classify_score(score: int) -> str:
    if score <= 19:
        return "LOW RISK"
    if score <= 39:
        return "LOW-MODERATE"
    if score <= 59:
        return "MODERATE"
    if score <= 79:
        return "HIGH"
    return "CRITICAL"

def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size}.0 B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    entropy = 0.0
    length = len(data)
    for count in freq:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)

def analyze_file_bytes(filename: str, content_type: str, data: bytes) -> dict:
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "unknown"
    entropy = shannon_entropy(data)

    score = 0
    findings = []
    recommendations = [
        "Confirm the sender and expected content before opening",
        "Keep your operating system and applications up to date"
    ]

    # Double extension check (e.g. invoice.pdf.exe)
    parts = filename.lower().split(".")
    if len(parts) >= 3 and parts[-1] in RISKY_EXTENSIONS:
        score += 45
        findings.append(f"Double file extension masquerading detected ({filename})")

    if EICAR_SIG in data or "eicar" in filename.lower() and ext != "zip":
        score = max(score, 95)
        findings.append("EICAR standard antivirus test signature matched in static byte buffer")

    if ext in RISKY_EXTENSIONS:
        score += 65
        findings.append(f"Executable or script file type (.{ext}) can execute arbitrary instructions")
        recommendations.append("Never run untrusted executables outside an isolated sandbox")
    elif ext in MACRO_EXTENSIONS:
        score += 55
        findings.append(f"Macro-enabled Office format (.{ext}) can execute embedded VBA code")
        recommendations.append("Keep macros disabled unless digitally signed by a trusted publisher")
    elif ext in ARCHIVE_EXTENSIONS:
        score += 15
        findings.append("Archive file contents cannot be fully verified until extracted")
        recommendations.append("Preview archive contents before extracting")

    for pattern, msg in SUSPICIOUS_PATTERNS:
        if re.search(pattern, data, re.IGNORECASE):
            score += 40
            findings.append(msg)

    if entropy > 7.6 and ext not in {"zip", "gz", "jpg", "jpeg", "png", "webp", "mp4", "pdf"}:
        score += 20
        findings.append(f"High Shannon entropy ({entropy}) indicates packed, encrypted, or obfuscated payload")

    # Magic bytes mismatch check
    if ext == "pdf" and len(data) >= 4 and not data.startswith(b"%PDF"):
        score += 35
        findings.append("File extension is .pdf but header does not match %PDF magic bytes")
    elif ext == "exe" and len(data) >= 2 and not data.startswith(b"MZ"):
        score += 25
        findings.append("File extension is .exe without standard PE/MZ header")

    score = min(100, score)
    if not findings:
        findings.append("No malicious signatures, suspicious macros, or anomalous headers detected")

    category = (
        "Archive" if ext in ARCHIVE_EXTENSIONS else
        "Executable / Script" if ext in RISKY_EXTENSIONS else
        "Macro Document" if ext in MACRO_EXTENSIONS else
        "Image" if (content_type or "").startswith("image/") else
        "Document / Data"
    )

    return {
        "type": "FILE",
        "target": filename,
        "score": score,
        "risk": classify_score(score),
        "findings": findings,
        "recommendations": recommendations,
        "tech": {
            "FILENAME": filename,
            "CATEGORY": category,
            "SIZE_HUMAN": format_bytes(len(data)),
            "EXTENSION": ext,
            "SIZE_BYTES": str(len(data)),
            "MIME": content_type or "application/octet-stream",
            "ENTROPY": f"{entropy} / 8.0",
            "SHA256": sha256,
            "MD5": md5
        }
    }

def analyze_wifi_params(ssid: str, security_type: str, dns_status: str, is_public: bool, password_protected: bool, https_only: bool) -> dict:
    ssid_clean = ssid.strip() or "Unnamed_Network"
    score = 0
    findings = []

    if security_type == "OPEN" or not password_protected:
        score += 45
        findings.append("Open or unencrypted wireless network exposes local traffic to passive interception")
    elif security_type in {"WEP", "WPA"}:
        score += 35
        findings.append(f"Legacy {security_type} encryption has known cryptographic weaknesses")

    if is_public:
        score += 20
        findings.append("Public or shared network increases exposure to Evil Twin APs and ARP spoofing")

    if dns_status == "Hijacked / Suspicious":
        score += 35
        findings.append("DNS configuration exhibits tampering or suspicious resolver behavior")

    if not https_only:
        score += 10
        findings.append("HTTPS-only browsing enforcement is disabled")

    score = min(100, score)
    if not findings:
        findings.append(f"{security_type} encryption active with password protection and normal DNS status")

    return {
        "type": "WIFI",
        "target": ssid_clean,
        "score": score,
        "risk": classify_score(score),
        "findings": findings,
        "recommendations": [
            "Use a trusted VPN on public or shared wireless networks",
            "Keep HTTPS-only mode enabled in your browser",
            "Disable automatic connection to open Wi-Fi hotspots"
        ],
        "tech": {
            "SSID": ssid_clean,
            "ENCRYPTION": security_type,
            "DNS_STATUS": dns_status,
            "PUBLIC_NETWORK": "Yes" if is_public else "No",
            "PASSWORD_PROTECTED": "Yes" if password_protected else "No",
            "HTTPS_ONLY": "Enabled" if https_only else "Disabled"
        }
    }

def analyze_url_target(raw_url: str, scan_type: str = "URL") -> dict:
    url = raw_url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    score = 0
    findings = []

    if parsed.scheme == "http":
        score += 30
        findings.append("Unencrypted HTTP transport — credentials and session tokens can be intercepted")

    if "xn--" in host:
        score += 45
        findings.append("Punycode (IDN homograph) encoding detected — potential lookalike domain spoofing")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 40
        findings.append("Raw IPv4 address used as host instead of a registered domain name")

    if host in SHORTENER_DOMAINS:
        score += 25
        findings.append("URL shortener masks the true destination domain")

    if host.count(".") >= 4:
        score += 20
        findings.append("Deep subdomain nesting commonly used in credential-harvesting pages")

    phishing_keywords = ["login", "verify", "secure-update", "wallet", "account-alert", "banking"]
    if any(k in parsed.path.lower() or k in host for k in phishing_keywords) and parsed.scheme == "http":
        score += 25
        findings.append("Sensitive authentication keywords present over an insecure HTTP connection")

    if "@" in url:
        score += 35
        findings.append("URL contains '@' credential-obfuscation syntax")

    score = min(100, score)
    if not findings:
        findings.append("Valid HTTPS structure with standard domain hierarchy and no obfuscation indicators")

    return {
        "type": scan_type,
        "target": host or url,
        "score": score,
        "risk": classify_score(score),
        "findings": findings,
        "recommendations": [
            "Verify the exact domain spelling before entering credentials",
            "Avoid downloading executables or archives from unverified links"
        ],
        "tech": {
            "FULL_URL": url,
            "PROTOCOL": parsed.scheme.upper(),
            "HOST": host or "N/A",
            "PATH": parsed.path or "/",
            "PUNYCODE": "Detected" if "xn--" in host else "None"
        }
    }
