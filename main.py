import os
import json
import uuid
import random
from datetime import datetime
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel

from database import get_conn, init_db
from scanners import analyze_file_bytes, analyze_wifi_params, analyze_url_target, format_bytes

app = FastAPI(title="CYBERSENTINEL API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

QUARANTINE_DIR = os.path.join(os.path.dirname(__file__), "quarantine")
FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "frontend"))
os.makedirs(QUARANTINE_DIR, exist_ok=True)

@app.on_event("startup")
def startup_event():
    init_db()

def now_formatted() -> str:
    return datetime.now().strftime("%b %d, %I:%M %p")

def save_scan_record(result: dict) -> dict:
    scan_id = f"scan-{uuid.uuid4().hex[:8]}"
    date_str = now_formatted()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        (
            scan_id,
            date_str,
            result["type"],
            result["target"],
            result["score"],
            result["risk"],
            json.dumps(result["findings"]),
            json.dumps(result["recommendations"]),
            json.dumps(result["tech"])
        )
    )
    conn.commit()
    conn.close()
    return {"id": scan_id, "date": date_str, **result}

# ==================== SCHEMAS ====================
class WifiRequest(BaseModel):
    ssid: str = ""
    security_type: str = "WPA2"
    dns_status: str = "Normal"
    is_public: bool = False
    password_protected: bool = True
    https_only: bool = True

class UrlRequest(BaseModel):
    url: str

class QrPayloadRequest(BaseModel):
    filename: str
    payload: str

# ==================== DASHBOARD & REPORTS ENDPOINTS ====================
@app.get("/api/dashboard")
def get_dashboard(demo: bool = True):
    conn = get_conn()
    cur = conn.cursor()

    if demo:
        cur.execute("SELECT * FROM scans ORDER BY rowid DESC")
    else:
        cur.execute("SELECT * FROM scans WHERE is_demo = 0 ORDER BY rowid DESC")
    scan_rows = cur.fetchall()

    if demo:
        cur.execute("SELECT * FROM transfers ORDER BY rowid DESC")
    else:
        cur.execute("SELECT * FROM transfers WHERE is_demo = 0 ORDER BY rowid DESC")
    transfer_rows = cur.fetchall()
    conn.close()

    scans = [
        {
            "id": r["id"],
            "date": r["date"],
            "type": r["type"],
            "target": r["target"],
            "score": r["score"],
            "risk": r["risk"],
            "findings": json.loads(r["findings"]),
            "recommendations": json.loads(r["recommendations"]),
            "tech": json.loads(r["tech"])
        }
        for r in scan_rows
    ]

    transfers = [
        {
            "id": r["id"],
            "code": r["access_code"],
            "filename": r["filename"],
            "type": r["file_type"],
            "date": r["created_at"],
            "status": r["status"],
            "recipient": r["recipient"]
        }
        for r in transfer_rows
    ]

    if demo:
        security_score = 71
        total_scans = 48 + max(0, len(scans) - 6)
        distribution = {"Low": 29, "Low-Moderate": 6, "Moderate": 3, "High": 2, "Critical": 8}
        gw_stats = {"total": 16, "scanned": 15, "safe": 11, "suspicious": 1, "dangerous": 4, "blocked": 5}
    else:
        total_scans = len(scans)
        avg_risk = (sum(s["score"] for s in scans) / total_scans) if total_scans else 0
        security_score = max(0, round(100 - avg_risk))
        distribution = {
            "Low": sum(1 for s in scans if s["risk"] == "LOW RISK"),
            "Low-Moderate": sum(1 for s in scans if s["risk"] == "LOW-MODERATE"),
            "Moderate": sum(1 for s in scans if s["risk"] == "MODERATE"),
            "High": sum(1 for s in scans if s["risk"] == "HIGH"),
            "Critical": sum(1 for s in scans if s["risk"] == "CRITICAL"),
        }
        safe_c = sum(1 for t in transfers if t["status"] == "SAFE")
        dang_c = sum(1 for t in transfers if t["status"] == "DANGEROUS")
        gw_stats = {
            "total": len(transfers),
            "scanned": len(transfers),
            "safe": safe_c,
            "suspicious": 0,
            "dangerous": dang_c,
            "blocked": dang_c
        }

    return {
        "security_score": security_score,
        "total_scans": total_scans,
        "distribution": distribution,
        "recent_scans": scans[:8],
        "gateway_stats": gw_stats,
        "recent_transfers": transfers[:6]
    }

@app.get("/api/reports")
def list_reports(search: str = "", type_filter: str = "ALL", risk_filter: str = "ALL", demo: bool = True):
    conn = get_conn()
    cur = conn.cursor()
    if demo:
        cur.execute("SELECT * FROM scans ORDER BY rowid DESC")
    else:
        cur.execute("SELECT * FROM scans WHERE is_demo = 0 ORDER BY rowid DESC")
    rows = cur.fetchall()
    conn.close()

    results = []
    for r in rows:
        if search and search.lower() not in r["target"].lower():
            continue
        if type_filter != "ALL" and r["type"] != type_filter:
            continue
        if risk_filter != "ALL" and r["risk"] != risk_filter:
            continue
        results.append({
            "id": r["id"],
            "date": r["date"],
            "type": r["type"],
            "target": r["target"],
            "score": r["score"],
            "risk": r["risk"],
            "findings": json.loads(r["findings"]),
            "recommendations": json.loads(r["recommendations"]),
            "tech": json.loads(r["tech"])
        })
    return results

# ==================== SCANNER ENDPOINTS ====================
@app.post("/api/scan/file")
async def scan_file_endpoint(file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > 20 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File exceeds 20 MB limit")
    analysis = analyze_file_bytes(file.filename or "upload.bin", file.content_type or "application/octet-stream", data)
    return save_scan_record(analysis)

@app.post("/api/scan/wifi")
def scan_wifi_endpoint(req: WifiRequest):
    analysis = analyze_wifi_params(
        req.ssid, req.security_type, req.dns_status,
        req.is_public, req.password_protected, req.https_only
    )
    return save_scan_record(analysis)

@app.post("/api/scan/url")
def scan_url_endpoint(req: UrlRequest):
    if not req.url.strip():
        raise HTTPException(status_code=400, detail="URL is required")
    analysis = analyze_url_target(req.url, scan_type="URL")
    return save_scan_record(analysis)

@app.post("/api/scan/qr")
def scan_qr_endpoint(req: QrPayloadRequest):
    payload = req.payload.strip()
    is_url = payload.lower().startswith(("http://", "https://"))
    if is_url:
        analysis = analyze_url_target(payload, scan_type="QR")
        analysis["target"] = req.filename
        analysis["findings"].insert(0, f"Decoded QR URL payload: {payload}")
        analysis["tech"]["IMAGE_FILE"] = req.filename
        analysis["tech"]["DECODED_PAYLOAD"] = payload
    else:
        score = 15 if "Unable to detect" in payload else 5
        analysis = {
            "type": "QR",
            "target": req.filename,
            "score": score,
            "risk": "LOW RISK",
            "findings": [f"Decoded QR payload: {payload}"],
            "recommendations": [
                "Preview decoded QR payloads before opening them on your phone",
                "Beware of tampered QR stickers on public signs"
            ],
            "tech": {
                "IMAGE_FILE": req.filename,
                "DECODED_PAYLOAD": payload,
                "PAYLOAD_TYPE": "Plain Text"
            }
        }
    return save_scan_record(analysis)

# ==================== SECURE GATEWAY ENDPOINTS ====================
@app.post("/api/gateway/upload")
async def gateway_upload(
    file: UploadFile = File(...),
    recipient: str = Form("recipient@example.com")
):
    data = await file.read()
    if len(data) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File exceeds 25 MB gateway limit")

    analysis = analyze_file_bytes(file.filename or "file.bin", file.content_type or "application/octet-stream", data)
    status = "DANGEROUS" if analysis["score"] >= 50 else "SAFE"

    transfer_id = uuid.uuid4().hex[:8]
    access_code = f"CS-{random.randint(1000, 9999)}"
    stored_path = os.path.join(QUARANTINE_DIR, f"{transfer_id}_{os.path.basename(file.filename or 'file.bin')}")

    with open(stored_path, "wb") as f:
        f.write(data)

    created_at = now_formatted()
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO transfers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
        (
            transfer_id,
            access_code,
            file.filename or "file.bin",
            stored_path,
            analysis["tech"]["CATEGORY"],
            len(data),
            recipient.strip() or "recipient@example.com",
            status,
            analysis["score"],
            json.dumps(analysis["findings"]),
            analysis["tech"]["SHA256"],
            created_at
        )
    )
    conn.commit()
    conn.close()

    return {
        "id": transfer_id,
        "code": access_code,
        "filename": file.filename,
        "type": analysis["tech"]["CATEGORY"],
        "size_human": format_bytes(len(data)),
        "recipient": recipient,
        "status": status,
        "score": analysis["score"],
        "findings": analysis["findings"],
        "sha256": analysis["tech"]["SHA256"],
        "created_at": created_at
    }

@app.get("/api/gateway/transfers")
def get_my_transfers():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM transfers WHERE is_demo = 0 ORDER BY rowid DESC")
    rows = cur.fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "code": r["access_code"],
            "filename": r["filename"],
            "type": r["file_type"],
            "recipient": r["recipient"],
            "status": r["status"],
            "score": r["score"],
            "created_at": r["created_at"]
        }
        for r in rows
    ]

@app.get("/api/gateway/verify")
def verify_transfer(transfer_id: str = "", access_code: str = ""):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM transfers WHERE id LIKE ? OR UPPER(access_code) = UPPER(?) ORDER BY rowid DESC LIMIT 1",
        (f"{transfer_id.strip()[:4]}%", access_code.strip())
    )
    row = cur.fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Transfer not found")

    return {
        "id": row["id"],
        "code": row["access_code"],
        "filename": row["filename"],
        "type": row["file_type"],
        "status": row["status"],
        "score": row["score"],
        "findings": json.loads(row["findings"]),
        "sha256": row["sha256"],
        "can_download": row["status"] == "SAFE" and bool(row["stored_path"] and os.path.exists(row["stored_path"]))
    }

@app.get("/api/gateway/download/{transfer_id}")
def download_transfer(transfer_id: str, access_code: str):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT * FROM transfers WHERE id = ? AND UPPER(access_code) = UPPER(?)", (transfer_id, access_code))
    row = cur.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Invalid Transfer ID or Access Code")
    if row["status"] != "SAFE":
        raise HTTPException(status_code=403, detail="File blocked in quarantine: flagged as DANGEROUS")
    if not row["stored_path"] or not os.path.exists(row["stored_path"]):
        raise HTTPException(status_code=410, detail="Quarantine file no longer available on disk")

    return FileResponse(row["stored_path"], filename=row["filename"])

# Serve Frontend Static Files
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
