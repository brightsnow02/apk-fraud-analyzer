import os
import json
import uuid
import shutil
from datetime import datetime

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from openai import OpenAI
import uvicorn

from backend.config import settings
from backend.analyze import (
    upload_apk, run_scan, get_report,
    extract_key_findings, analyze_with_openai,
    calculate_risk_score, check_virustotal,
    run_source_analysis
)
from backend.pdf_report import generate_pdf

# ── App setup ──────────────────────────────────────────
app = FastAPI(
    title="BOI APK Fraud Analyzer",
    description="GenAI-powered Android APK malware detection for Bank of India",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

openai_client = OpenAI(api_key=settings.OPENAI_API_KEY)
jobs = {}

# ── Routes ─────────────────────────────────────────────
@app.get("/")
def root():
    return {
        "service": "BOI APK Fraud Analyzer",
        "version": "1.0.0",
        "status": "running",
        "mobsf_url": settings.MOBSF_URL,
        "endpoints": [
            "POST /analyze     — upload APK for analysis",
            "GET  /result/{id} — get analysis result",
            "GET  /report/{id} — download PDF report",
            "GET  /jobs        — list all analysis jobs",
        ]
    }


@app.post("/analyze")
async def analyze_apk(file: UploadFile = File(...)):
    if not file.filename.endswith(".apk"):
        raise HTTPException(status_code=400, detail="Only .apk files are accepted")

    job_id    = str(uuid.uuid4())[:8].upper()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    apk_path  = f"{settings.UPLOAD_DIR}/{job_id}_{file.filename}"

    os.makedirs(settings.UPLOAD_DIR,  exist_ok=True)
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)

    with open(apk_path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    jobs[job_id] = {
        "job_id"   : job_id,
        "filename" : file.filename,
        "status"   : "processing",
        "timestamp": timestamp,
        "apk_path" : apk_path
    }

    print(f"\n[JOB {job_id}] Starting analysis of {file.filename}")

    try:
        # ── Pipeline ───────────────────────────────────
        vt_result   = check_virustotal(apk_path, settings.VT_API_KEY)
        scan_hash   = upload_apk(apk_path)
        run_scan(scan_hash)
        report      = get_report(scan_hash)
        findings    = extract_key_findings(report)
        ai_result   = analyze_with_openai(findings, vt_result)
        final_score = calculate_risk_score(findings, ai_result)

        source_results = run_source_analysis(
            scan_hash, report,
            settings.MOBSF_URL,
            settings.MOBSF_API_KEY,
            openai_client
        )

        # ── Save reports ───────────────────────────────
        full_report = {
            "job_id"          : job_id,
            "filename"        : file.filename,
            "timestamp"       : timestamp,
            "app_info"        : findings,
            "ai_analysis"     : ai_result,
            "final_risk_score": final_score,
            "vt_result"       : vt_result,
            "source_analysis" : source_results
        }

        json_path = f"{settings.REPORTS_DIR}/{job_id}_report.json"
        with open(json_path, "w") as f:
            json.dump(full_report, f, indent=2)

        pdf_path = f"{settings.REPORTS_DIR}/{job_id}_BOI_Report.pdf"
        generate_pdf(full_report, pdf_path)

        jobs[job_id].update({
            "status"       : "completed",
            "verdict"      : ai_result.get("verdict"),
            "risk_score"   : final_score,
            "confidence"   : ai_result.get("confidence"),
            "fraud_category": ai_result.get("fraud_category"),
            "app_name"     : findings.get("app_name"),
            "json_report"  : json_path,
            "pdf_report"   : pdf_path
        })

        print(f"[JOB {job_id}] ✓ Complete — {ai_result.get('verdict')} ({final_score}/100)")

        return {
            "job_id"              : job_id,
            "status"              : "completed",
            "verdict"             : ai_result.get("verdict"),
            "risk_score"          : final_score,
            "confidence"          : ai_result.get("confidence"),
            "fraud_category"      : ai_result.get("fraud_category"),
            "app_name"            : findings.get("app_name"),
            "package_name"        : findings.get("package_name"),
            "dangerous_permissions": len(findings.get("dangerous_permissions", [])),
            "summary"             : ai_result.get("summary"),
            "key_threats"         : ai_result.get("key_threats", []),
            "mitre_techniques"    : ai_result.get("mitre_techniques", []),
            "bank_customer_impact": ai_result.get("bank_customer_impact"),
            "recommended_action"  : ai_result.get("recommended_action"),
            "pdf_download"        : f"/report/{job_id}",
            "source_findings"     : source_results,
            "source_critical"     : sum(
                1 for r in source_results
                for f in r["findings"]
                if f.get("severity") == "CRITICAL"
            ),
            "source_high"         : sum(
                1 for r in source_results
                for f in r["findings"]
                if f.get("severity") == "HIGH"
            )
        }

    except Exception as e:
        jobs[job_id]["status"] = "failed"
        jobs[job_id]["error"]  = str(e)
        print(f"[JOB {job_id}] ✗ Failed — {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/result/{job_id}")
def get_result(job_id: str):
    job_id = job_id.upper()
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    return jobs[job_id]


@app.get("/report/{job_id}")
def download_report(job_id: str):
    job_id = job_id.upper()
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")

    job = jobs[job_id]
    if job["status"] != "completed":
        raise HTTPException(status_code=400, detail=f"Job status: {job['status']}")

    pdf_path = job.get("pdf_report")
    if not pdf_path or not os.path.exists(pdf_path):
        raise HTTPException(status_code=404, detail="PDF report not found")

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=f"BOI_APK_Report_{job_id}.pdf"
    )


@app.get("/jobs")
def list_jobs():
    return {
        "total": len(jobs),
        "jobs": [
            {
                "job_id"    : j["job_id"],
                "filename"  : j.get("filename"),
                "status"    : j.get("status"),
                "verdict"   : j.get("verdict"),
                "risk_score": j.get("risk_score"),
                "timestamp" : j.get("timestamp")
            }
            for j in jobs.values()
        ]
    }


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=True)