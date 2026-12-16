import requests
import json
import sys
import hashlib
import time
import os
from openai import OpenAI
from backend.config import settings

# ── All config from settings ───────────────────────────
MOBSF_URL     = settings.MOBSF_URL
MOBSF_API_KEY = settings.MOBSF_API_KEY
OPENAI_API_KEY = settings.OPENAI_API_KEY
VT_API_KEY    = settings.VT_API_KEY

mobsf_headers = {"Authorization": MOBSF_API_KEY}
openai_client = OpenAI(api_key=OPENAI_API_KEY)

# ── MobSF functions ────────────────────────────────────
def upload_apk(apk_path):
    print(f"[1/4] Uploading {apk_path} to MobSF...")
    with open(apk_path, "rb") as f:
        response = requests.post(
            f"{MOBSF_URL}/api/v1/upload",
            files={"file": (apk_path, f, "application/octet-stream")},
            headers=mobsf_headers
        )
    result    = response.json()
    scan_hash = result.get("hash")
    print(f"    APK uploaded. Hash: {scan_hash}")
    return scan_hash


def run_scan(scan_hash):
    print(f"[2/4] Running static analysis...")
    requests.post(
        f"{MOBSF_URL}/api/v1/scan",
        data={"hash": scan_hash},
        headers=mobsf_headers
    )
    print(f"    Scan complete.")


def get_report(scan_hash):
    print(f"[3/4] Fetching analysis report...")
    response = requests.post(
        f"{MOBSF_URL}/api/v1/report_json",
        data={"hash": scan_hash},
        headers=mobsf_headers
    )
    report = response.json()
    print(f"    Report fetched. Found {len(report.get('permissions', {}))} permissions.")
    return report


# ── VirusTotal ─────────────────────────────────────────
def check_virustotal(apk_path, vt_api_key):
    hash_func = hashlib.sha256()
    with open(apk_path, "rb") as f:
        while chunk := f.read(8192):
            hash_func.update(chunk)
    sha_256 = hash_func.hexdigest()

    url      = f"https://www.virustotal.com/api/v3/files/{sha_256}"
    headers  = {"x-apikey": vt_api_key}
    response = requests.get(url, headers=headers)

    if response.status_code == 404:
        return {
            "malicious_engines": 0,
            "total_engines"    : 0,
            "detection_ratio"  : "0/0",
            "threat_label"     : "Not seen before",
            "sha256"           : sha_256
        }

    attrs  = response.json()["data"]["attributes"]
    stats  = attrs["last_analysis_stats"]

    malicious  = stats.get("malicious",  0)
    suspicious = stats.get("suspicious", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + undetected

    threat_categories = attrs.get("popular_threat_classification", {}).get("popular_threat_category", [])
    threat_names      = attrs.get("popular_threat_classification", {}).get("popular_threat_name", [])
    threat_label      = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "Unknown")

    return {
        "malicious_engines": malicious,
        "total_engines"    : total,
        "detection_ratio"  : f"{malicious}/{total}",
        "threat_label"     : threat_label,
        "top_threat_name"  : threat_names[0]["value"] if threat_names else "Unknown",
        "threat_category"  : threat_categories[0]["value"] if threat_categories else "Unknown",
        "all_threat_names" : [i["value"] for i in threat_names] if threat_names else [],
        "sha256"           : sha_256
    }


# ── Report extraction ──────────────────────────────────
def extract_key_findings(report):
    return {
        "app_name"            : report.get("app_name", "Unknown"),
        "package_name"        : report.get("package_name", "Unknown"),
        "dangerous_permissions": [
            p for p, i in report.get("permissions", {}).items()
            if i.get("status") == "dangerous"
        ],
        "security_issues"     : [
            i.get("title", "")
            for i in report.get("code_analysis", {}).get("findings", {}).values()
            if i.get("level") in ["high", "warning"]
        ][:15],
        "hardcoded_secrets"   : report.get("secrets", [])[:10],
        "trackers"            : report.get("trackers", {}).get("trackers", []),
        "urls_found"          : report.get("urls", [])[:20],
        "api_calls"           : list(report.get("android_api", {}).keys())[:20],
        "certificate_info"    : report.get("certificate_info", ""),
        "network_security"    : report.get("network_security", {}),
    }


# ── AI metadata analysis ───────────────────────────────
def analyze_with_openai(findings, vt_result):
    print(f"[4/4] Running AI fraud analysis...")

    prompt = f"""You are a senior mobile security analyst at Bank of India's
Cyber Fraud Prevention Team with 10 years of experience analyzing Android malware.

ANALYSIS CONTEXT:
- A risk score above 70 = MALICIOUS
- A risk score 40-70 = SUSPICIOUS
- A risk score below 40 = BENIGN
- Package names that don't match app names are a strong fraud signal
- Apps requesting SMS + CALL_LOG + LOCATION together = high spyware risk
- Hardcoded IPs or suspicious URLs = C2 communication risk
- Fake app names (claiming to be Lazada, PayTM, BOI etc) = phishing risk

APK SCAN DATA:
{json.dumps(findings, indent=2)}

VIRUSTOTAL THREAT INTELLIGENCE:
{json.dumps(vt_result, indent=2)}

Analyze and respond ONLY with valid JSON, no markdown, no extra text:
{{
  "verdict": "MALICIOUS or SUSPICIOUS or BENIGN",
  "confidence": <number 0-100>,
  "risk_score": <number 0-100>,
  "fraud_category": "one of: Banking Trojan / Spyware / Fake App / Adware / Ransomware / RAT / Clean",
  "summary": "3 sentence explanation referencing specific findings from the scan data",
  "key_threats": [
    "specific threat with evidence from scan",
    "specific threat with evidence from scan",
    "specific threat with evidence from scan"
  ],
  "mitre_techniques": [
    "Txxxx - Technique Name: why it applies to this sample",
    "Txxxx - Technique Name: why it applies to this sample"
  ],
  "suspicious_indicators": [
    "specific indicator 1",
    "specific indicator 2"
  ],
  "bank_customer_impact": "specific explanation of what data could be stolen",
  "recommended_action": "specific prioritized action for Bank of India security team"
}}"""

    response = openai_client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
        max_tokens=1000
    )

    raw = response.choices[0].message.content.strip()
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]

    return json.loads(raw[raw.find("{"):raw.rfind("}") + 1])


# ── Risk score ─────────────────────────────────────────
def calculate_risk_score(findings, ai_result):
    score  = min(len(findings["dangerous_permissions"]) * 4, 30)
    score += min(len(findings["security_issues"]) * 2, 20)
    score += min(len(findings["hardcoded_secrets"]) * 5, 20)
    score += min(len(findings["trackers"]) * 3, 15)

    urls = findings.get("urls_found", [])
    url_strings = []
    for u in urls:
        if isinstance(u, str):
            url_strings.append(u)
        elif isinstance(u, dict):
            url_strings.append(str(u.get("url", "") or u.get("path", "") or ""))

    score += 15 if any(
        "bank" in u.lower() or "pay" in u.lower()
        for u in url_strings
    ) else 0

    return min(int((score * 0.4) + (ai_result["risk_score"] * 0.6)), 100)


# ── Source code analysis ───────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "getLastKnownLocation", "requestLocationUpdates",
    "SmsManager", "sendTextMessage", "getSmsMessages",
    "Camera", "MediaRecorder", "AudioRecord",
    "AccessibilityEvent", "onAccessibilityEvent",
    "KeyEvent", "getKeyCode",
    "getDeviceId", "getSubscriberId", "getSimSerialNumber",
    "ContentResolver", "CallLog",
    "DevicePolicyManager", "BOOT_COMPLETED",
    "TYPE_APPLICATION_OVERLAY", "SYSTEM_ALERT_WINDOW",
    "VpnService", "Cipher", "SecretKeySpec",
    "HttpURLConnection", "openConnection",
    "Runtime.getRuntime", "exec(",
    "startForeground", "Base64",
]


def extract_target_files(report):
    targets = {}
    for key in ["services", "receivers"]:
        for cls in report.get(key, []):
            if cls.startswith("android") or cls.startswith("androidx"):
                continue
            targets[cls] = {
                "rule"    : key,
                "reason"  : f"Registered {key[:-1]} — runs silently in background",
                "severity": "high"
            }
    return [
        {
            "class"   : cls,
            "path"    : cls.replace(".", "/") + ".java",
            "reason"  : meta["reason"],
            "severity": meta["severity"]
        }
        for cls, meta in targets.items()
    ]


def fetch_source(scan_hash, file_path):
    r = requests.post(
        f"{MOBSF_URL}/api/v1/view_source",
        headers=mobsf_headers,
        data={"hash": scan_hash, "file": file_path, "type": "java"}
    )
    return r.json().get("data", "")


def extract_suspicious_context(source, context_lines=15):
    lines     = source.splitlines()
    total     = len(lines)
    collected = set()

    for i, line in enumerate(lines):
        for keyword in SUSPICIOUS_KEYWORDS:
            if keyword in line:
                start = max(0, i - context_lines)
                end   = min(total, i + context_lines)
                for j in range(start, end):
                    collected.add(j)
                break

    if not collected:
        return ""

    sorted_lines = sorted(collected)
    result       = []
    prev         = None

    for i in sorted_lines:
        if prev is not None and i > prev + 1:
            result.append(f"... [{i - prev - 1} lines skipped] ...")
        result.append(f"{i+1:4d}  {lines[i]}")
        prev = i

    return "\n".join(result)


def analyze_source_file(filename, source_code, mobsf_reason):
    extracted = extract_suspicious_context(source_code)
    if not extracted:
        extracted = source_code[:3000]

    prompt = f"""You are a malware analyst. Analyze this decompiled Android Java file.

MobSF flagged this file for: {mobsf_reason}

Suspicious sections extracted:
File: {filename}
```java
{extracted}
```

For each finding use this exact format:
FINDING: <method name>
SEVERITY: <CRITICAL|HIGH|MEDIUM|LOW>
BEHAVIOR: <plain english explanation>
CODE: <suspicious lines>
---

If completely clean respond only: CLEAN"""

    response = openai_client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
        max_tokens=1500,
        temperature=0
    )
    return response.choices[0].message.content


def parse_source_findings(ai_text):
    if not ai_text or ai_text.strip() == "CLEAN":
        return []
    findings = []
    for block in ai_text.strip().split("---"):
        block = block.strip()
        if "FINDING:" not in block:
            continue
        f = {}
        for line in block.splitlines():
            for key in ["FINDING", "SEVERITY", "BEHAVIOR", "CODE"]:
                if line.startswith(f"{key}:"):
                    f[key.lower()] = line.replace(f"{key}:", "").strip()
        if f:
            findings.append(f)
    return findings


def run_source_analysis(scan_hash, report, mobsf_url, mobsf_key, openai_client):
    target_files = extract_target_files(report)
    all_results  = []

    for target in target_files:
        fname  = target["path"].split("/")[-1]
        source = fetch_source(scan_hash, target["path"])

        if not source:
            continue

        ai_output = analyze_source_file(fname, source, target["reason"])
        findings  = parse_source_findings(ai_output)

        all_results.append({
            "file"    : fname,
            "path"    : target["path"],
            "findings": findings
        })

        time.sleep(0.3)

    return all_results


# ── CLI entry point ────────────────────────────────────
if __name__ == "__main__":
    from pdf_report import generate_pdf

    apk_path = sys.argv[1] if len(sys.argv) > 1 else "sample.apk"

    print("\nBOI APK Analyzer — Powered by AI")
    print("=" * 60)

    print("[0/4] Checking VirusTotal...")
    vt_result = check_virustotal(apk_path, VT_API_KEY)
    print(f"    VT Result: {vt_result['detection_ratio']} | {vt_result['threat_label']}")

    scan_hash   = upload_apk(apk_path)
    run_scan(scan_hash)
    report      = get_report(scan_hash)
    findings    = extract_key_findings(report)
    ai_result   = analyze_with_openai(findings, vt_result)
    final_score = calculate_risk_score(findings, ai_result)

    print(f"\nVerdict    : {ai_result.get('verdict')}")
    print(f"Risk Score : {final_score}/100")
    print(f"Category   : {ai_result.get('fraud_category')}")