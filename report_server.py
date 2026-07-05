# report_server.py
import os, gzip, json, sqlite3, secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, HTTPException, Query
from fastapi.responses import FileResponse
import uvicorn

BASE_DIR   = Path(__file__).parent
HAR_DIR    = Path(os.environ.get("HAR_DIR", BASE_DIR / "received_har"))
DB_PATH    = Path(os.environ.get("DB_PATH", BASE_DIR / "reports.db"))
URL_SECRET = os.environ.get("PROXYPIN_URL_SECRET", "")   # empty = no auth
MAX_BYTES  = int(os.environ.get("MAX_BYTES", 20 * 1024 * 1024))
HAR_DIR.mkdir(parents=True, exist_ok=True)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS reports(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        received_at TEXT NOT NULL, rule_name TEXT, method TEXT,
        url TEXT, status INTEGER, duration_ms INTEGER, file_path TEXT NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_reports_url  ON reports(url)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_reports_rule ON reports(rule_name)")

app = FastAPI(title="ProxyPin Report Server")

async def ingest(request: Request):
    raw = await request.body()
    if len(raw) > MAX_BYTES:
        raise HTTPException(413, "payload too large")
    enc = (request.headers.get("content-encoding") or "").lower()
    try:
        body = gzip.decompress(raw) if "gzip" in enc else raw
    except Exception as e:
        raise HTTPException(400, f"gzip decompress failed: {e}")
    try:
        entry = json.loads(body.decode("utf-8", errors="replace"))
    except Exception as e:
        raise HTTPException(400, f"json decode failed: {e}")
    if not isinstance(entry, dict) or ("request" not in entry and "response" not in entry):
        raise HTTPException(400, "expected a single HAR entry")

    req, resp = entry.get("request") or {}, entry.get("response") or {}
    rule_name = request.headers.get("x-report-name")
    duration  = entry.get("time")

    har = {"log": {"version": "1.2",
                   "creator": {"name": "proxypin-report-server", "version": "1.0"},
                   "entries": [entry]}}
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")[:-3]
    fname = HAR_DIR / f"har_{ts}.har"
    fname.write_text(json.dumps(har, ensure_ascii=False), encoding="utf-8")

    with db() as c:
        cur = c.execute("""INSERT INTO reports(received_at, rule_name, method, url, status, duration_ms, file_path)
                           VALUES(?,?,?,?,?,?,?)""",
            (datetime.now(timezone.utc).isoformat(), rule_name,
             req.get("method"), req.get("url"), resp.get("status"),
             int(duration) if isinstance(duration, (int, float)) else None, str(fname)))
        return {"ok": True, "id": cur.lastrowid}

@app.post("/report")
async def report_open(request: Request):
    if URL_SECRET:
        raise HTTPException(404)   # force use of the secret path
    return await ingest(request)

@app.post("/report/{token}")
async def report_secret(token: str, request: Request):
    if not URL_SECRET or not secrets.compare_digest(token, URL_SECRET):
        raise HTTPException(404)
    return await ingest(request)

@app.get("/reports")
def list_reports(q: Optional[str] = None, rule: Optional[str] = None,
                 status: Optional[int] = None, limit: int = 100, offset: int = 0):
    sql, args = "SELECT id,received_at,rule_name,method,url,status,duration_ms FROM reports WHERE 1=1", []
    if q:      sql += " AND url LIKE ?";    args.append(f"%{q}%")
    if rule:   sql += " AND rule_name = ?"; args.append(rule)
    if status: sql += " AND status = ?";    args.append(status)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"; args += [limit, offset]
    with db() as c:
        return {"items": [dict(r) for r in c.execute(sql, args).fetchall()]}

@app.get("/reports/{rid}")
def get_report(rid: int):
    with db() as c:
        row = c.execute("SELECT file_path FROM reports WHERE id=?", (rid,)).fetchone()
    if not row: raise HTTPException(404)
    return FileResponse(row["file_path"], media_type="application/json",
                        filename=Path(row["file_path"]).name)

@app.get("/healthz")
def health(): return {"ok": True}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
