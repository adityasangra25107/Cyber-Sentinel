import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "cybersentinel.db")

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        date TEXT NOT NULL,
        type TEXT NOT NULL,
        target TEXT NOT NULL,
        score INTEGER NOT NULL,
        risk TEXT NOT NULL,
        findings TEXT NOT NULL,
        recommendations TEXT NOT NULL,
        tech TEXT NOT NULL,
        is_demo INTEGER DEFAULT 0
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY,
        access_code TEXT NOT NULL,
        filename TEXT NOT NULL,
        stored_path TEXT,
        file_type TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        recipient TEXT NOT NULL,
        status TEXT NOT NULL,
        score INTEGER NOT NULL,
        findings TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL,
        is_demo INTEGER DEFAULT 0
    )
    """)

    # Seed realistic demo data if empty
    cur.execute("SELECT COUNT(*) FROM scans")
    if cur.fetchone()[0] == 0:
        demo_scans = [
            (
                "scan-demo-1", "Dec 05, 01:13 PM", "FILE", "eicar_com.zip", 15, "LOW RISK",
                json.dumps(["Archive file contents cannot be verified until extracted"]),
                json.dumps([
                    "Confirm the sender and expected content before opening",
                    "Keep your operating system and applications up to date",
                    "Preview archive contents before extracting"
                ]),
                json.dumps({
                    "FILENAME": "eicar_com.zip", "CATEGORY": "Archive", "SIZE_HUMAN": "184.0 B",
                    "EXTENSION": "zip", "SIZE_BYTES": "184", "MIME": "application/zip",
                    "SHA256": "2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad",
                    "MD5": "6ce6f415d8475545be5ba114f208b0ff"
                }),
                1
            ),
            (
                "scan-demo-2", "Dec 05, 01:13 PM", "FILE", "package.json", 10, "LOW RISK",
                json.dumps(["JSON manifest contains dependency script hooks; verify lifecycle scripts before running npm install"]),
                json.dumps(["Inspect postinstall scripts before installing packages", "Use lockfiles to pin trusted versions"]),
                json.dumps({
                    "FILENAME": "package.json", "CATEGORY": "Configuration / JSON", "SIZE_HUMAN": "1.2 KB",
                    "EXTENSION": "json", "SIZE_BYTES": "1228", "MIME": "application/json",
                    "SHA256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                    "MD5": "098f6bcd4621d373cade4e832627b4f6"
                }),
                1
            ),
            (
                "scan-demo-3", "Dec 05, 01:13 PM", "FILE", "IMG_1636.jpeg", 0, "LOW RISK",
                json.dumps(["Standard JPEG image header verified; no embedded executable payload detected"]),
                json.dumps(["Safe to preview in standard image viewers", "Strip EXIF metadata before sharing publicly"]),
                json.dumps({
                    "FILENAME": "IMG_1636.jpeg", "CATEGORY": "Image", "SIZE_HUMAN": "2.4 MB",
                    "EXTENSION": "jpeg", "SIZE_BYTES": "2516582", "MIME": "image/jpeg",
                    "SHA256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
                    "MD5": "d41d8cd98f00b204e9800998ecf8427e"
                }),
                1
            ),
            (
                "scan-demo-4", "Oct 31, 02:15 PM", "WIFI", "Miet-5g", 0, "LOW RISK",
                json.dumps(["WPA2 encryption active with password protection and normal DNS status"]),
                json.dumps(["Keep HTTPS-only mode enabled while browsing", "Avoid sensitive banking on shared campus networks without VPN"]),
                json.dumps({
                    "SSID": "Miet-5g", "ENCRYPTION": "WPA2", "DNS_STATUS": "Normal",
                    "PUBLIC_NETWORK": "No", "PASSWORD_PROTECTED": "Yes", "HTTPS_ONLY": "Enabled"
                }),
                1
            ),
            (
                "scan-demo-5", "Oct 31, 02:14 PM", "FILE", "2025a1r053.pdf", 0, "LOW RISK",
                json.dumps(["PDF structure clean; no JavaScript actions or auto-launch triggers detected"]),
                json.dumps(["Open in an updated browser or sandboxed PDF reader"]),
                json.dumps({
                    "FILENAME": "2025a1r053.pdf", "CATEGORY": "Document", "SIZE_HUMAN": "412.0 KB",
                    "EXTENSION": "pdf", "SIZE_BYTES": "421888", "MIME": "application/pdf",
                    "SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    "MD5": "5eb63bbbe01eeed093cb22bb8f5acdc3"
                }),
                1
            ),
            (
                "scan-demo-6", "Oct 31, 02:14 PM", "FILE", "eicar_com.zip", 15, "LOW RISK",
                json.dumps(["Archive file contents cannot be verified until extracted"]),
                json.dumps(["Confirm the sender and expected content before opening", "Preview archive contents before extracting"]),
                json.dumps({
                    "FILENAME": "eicar_com.zip", "CATEGORY": "Archive", "SIZE_HUMAN": "184.0 B",
                    "EXTENSION": "zip", "SIZE_BYTES": "184", "MIME": "application/zip",
                    "SHA256": "2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad",
                    "MD5": "6ce6f415d8475545be5ba114f208b0ff"
                }),
                1
            )
        ]
        cur.executemany("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", demo_scans)

    cur.execute("SELECT COUNT(*) FROM transfers")
    if cur.fetchone()[0] == 0:
        demo_transfers = [
            ("7i-u91a2", "CS-7102", "project_report.pdf", None, "PDF document", 421888, "peer@college.edu", "SAFE", 0, json.dumps(["Clean PDF document"]), "e3b0c44298fc1c149afbf4c8996fb924", "Dec 05, 01:18 PM", 1),
            ("LT5582b1", "CS-9914", "eicar_test.txt", None, "Plain text", 68, "test@college.edu", "DANGEROUS", 95, json.dumps(["EICAR signature detected"]), "275a021bbfb6489e54d471899f7db9d1", "Dec 05, 01:14 PM", 1),
            ("u07133c4", "CS-3301", "notes.txt", None, "Plain text", 1024, "friend@college.edu", "SAFE", 0, json.dumps(["No threats detected"]), "9f86d081884c7d659a2feaa0c55ad015", "Dec 05, 01:04 PM", 1),
            ("Q_ow44d9", "CS-4410", "readme.txt", None, "Plain text", 2048, "team@college.edu", "SAFE", 0, json.dumps(["No threats detected"]), "4b227777d4dd1fc61c6f884f48641d02", "Dec 05, 01:03 PM", 1),
            ("jVKt55e0", "CS-5529", "schedule.txt", None, "Plain text", 512, "lab@college.edu", "SAFE", 0, json.dumps(["No threats detected"]), "5eb63bbbe01eeed093cb22bb8f5acdc3", "Dec 05, 01:01 PM", 1),
            ("1M0B66f7", "CS-8841", "payload_sample.txt", None, "Plain text", 320, "audit@college.edu", "DANGEROUS", 85, json.dumps(["Suspicious macro/script indicators"]), "6ce6f415d8475545be5ba114f208b0ff", "Dec 05, 01:01 PM", 1)
        ]
        cur.executemany("INSERT INTO transfers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", demo_transfers)

    conn.commit()
    conn.close()
