from datetime import datetime
from fastapi import FastAPI
from dotenv import load_dotenv
import requests
import hashlib
import os, json, subprocess
from subprocess import TimeoutExpired
import time
from fastapi import BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from threading import Lock
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from fastapi.responses import FileResponse


load_dotenv()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
app = FastAPI()

CACHE_PATH = "data/ai_cache.json"

POLICIES = [
    {
        "id": "P1",
        "name": "Critical secret varsa build fail",
        "condition": lambda f: f["risk"] == "critical",
        "action": "FAIL"
    },
    {
        "id": "P2",
        "name": "High secret >3 ise fail",
        "condition": lambda f: f["risk"] == "high" and f.get("count", 1) > 3,
        "action": "FAIL"
    },
    {
        "id": "P3",
        "name": "Multi-tool yakalanan secret yüksek risk",
        "condition": lambda f: len(f.get("tools", [])) > 1,
        "action": "FAIL"
    },
    {
        "id": "P4",
        "name": "Medium fazla ise warning",
        "condition": lambda f: f["risk"] == "medium" and f.get("count", 1) > 5,
        "action": "WARN"
    },
    {
        "id": "P5",
        "name": "Critical IaC varsa build fail",
        "condition": lambda f: f["type"] == "iac" and f["risk"] == "critical",
        "action": "FAIL"
    }
]

# ---------------- AI SCAN & CACHE ----------------
def ai_analyze(f):

    file = (f.get("file") or "").lower()
    rule = (f.get("rule") or "").lower()

    # 🔥 cache key
    raw = (
        (f.get("value") or "") +
        (f.get("rule") or "") +
        (f.get("file") or "") +
        str(f.get("line") or "")
    )
    cache_key = hashlib.md5(raw.encode()).hexdigest()

    cache = load_cache()

    if cache_key in cache:
        c = cache[cache_key]
        if "risk" in c and "confidence" in c:
            return c["risk"], c["confidence"]

    # -------- FAST RULES --------
    if not file:
        return "medium", 0.5

    if any(x in file for x in ["test", "mock", "example"]):
        return "low", 0.2

    if "private" in rule and "key" in rule:
        return "critical", 0.95

    if "aws" in rule:
        return "critical", 0.9

    if "token" in rule or "apikey" in rule:
        return "high", 0.8

    # -------- AI --------
    prompt = f"""
    Classify this security finding:

    Rule: {f['rule']}
    File: {f['file']}
    Value: {f['value']}

    Return ONLY JSON:
    {{ "risk": "low|medium|high|critical", "confidence": 0-1 }}
    """

    try:
        res = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENAI_API_KEY}",
                "Content-Type": "application/json"
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "Return only JSON."},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0
            }
        )

        data = res.json()
        content = data["choices"][0]["message"]["content"].strip()

        try:
            parsed = json.loads(content)
        except:
            return "medium", 0.5

        result = {
            "risk": parsed.get("risk", "medium"),
            "confidence": parsed.get("confidence", 0.5)
        }

        # 🔥 cache yaz
        cache[cache_key] = result
        save_cache(cache)

        return result["risk"], result["confidence"]

    except:
        return "medium", 0.5

def explain_finding(f):

    raw = (
    (f.get("value") or "") +
    (f.get("rule") or "") +
    (f.get("file") or "") +
    str(f.get("line") or "")
    )
    cache_key = hashlib.md5(raw.encode()).hexdigest()

    cache = load_cache()

    # HASH CACHE
    if cache_key in cache and "explanation" in cache[cache_key]:
        return cache[cache_key]["explanation"]

    # RULE CACHE (daha güçlü)
    rule_key = f"rule::{f.get('rule')}"
    if rule_key in cache:
        return cache[rule_key]

    # IaC fallback
    if f["type"] != "secret":
        return {
            "why_risky": "Misconfiguration güvenlik riski oluşturur",
            "exploit_scenario": "Yanlış yapılandırma unauthorized erişime yol açabilir",
            "fix": "Best practice configuration uygulanmalıdır"
        }

    prompt = f"""
    You are a senior application security engineer.

    Analyze this finding deeply and SPECIFICALLY.

    Context:
    - Rule: {f['rule']}
    - File: {f['file']}
    - Line: {f.get('line')}
    - Value (partial): {f['value']}
    - Occurrence count: {f.get('count', 1)}
    - Detected by tools: {f.get('tools', [])}

    Instructions:
    - Do NOT give generic answers
    - Explain based on THIS file and THIS context
    - If the file path gives a clue (config, test, prod), use it
    - If repeated findings exist, mention risk amplification

    Return JSON:
    {{
    "why_risky": "... (contextual explanation)",
    "exploit_scenario": "... (realistic attack path)",
    "fix": "... (specific actionable fix, not generic)"
    }}
    """

    try:
        res = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENAI_API_KEY}",
                "Content-Type": "application/json"
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": "Return JSON only"},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0.3
            }
        )

        content = res.json()["choices"][0]["message"]["content"]
        result = json.loads(content)

        # HASH cache
        cache.setdefault(cache_key, {})
        cache[cache_key]["explanation"] = result

        # RULE cache
        cache[rule_key] = result

        save_cache(cache)

        return result

    except:
        return {}

def load_cache():
    if not os.path.exists(CACHE_PATH):
        return {}

    try:
        with open(CACHE_PATH) as f:
            return json.load(f)
    except:
        return {}

def save_cache(cache):
    with open(CACHE_PATH, "w") as f:
        json.dump(cache, f, indent=2)


# ---------------- SCAN -----------------------
def run_gitleaks(repo_path, repo_name):
    today = datetime.now().strftime("%Y-%m-%d")
    base = f"data/scans/{today}"
    os.makedirs(base, exist_ok=True)

    output = f"{base}/{repo_name}_gitleaks.json"

    subprocess.run([
        "gitleaks",
        "detect",
        "--source", repo_path,
        "--report-format", "json",
        "--report-path", output,
        "--no-banner"
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


    if not os.path.exists(output):
        with open(output, "w") as f:
            json.dump([], f)

    return output

def run_trufflehog(repo_path, repo_name):
    today = datetime.now().strftime("%Y-%m-%d")
    base = f"data/scans/{today}"
    os.makedirs(base, exist_ok=True)

    output = f"{base}/{repo_name}_trufflehog.json"

    subprocess.run([
        "/usr/local/bin/trufflehog",
        "filesystem",
        repo_path,
        "--json"
    ], stdout=open(output, "w"), stderr=subprocess.DEVNULL)

    if not os.path.exists(output):
        with open(output, "w") as f:
            json.dump([], f)

    return output

def run_checkov(repo_path, repo_name):
    today = datetime.now().strftime("%Y-%m-%d")
    base = os.path.abspath(f"data/scans/{today}")
    os.makedirs(base, exist_ok=True)

    output = f"{base}/{repo_name}_checkov.json"

    with open(output, "w") as f:
        try:
            subprocess.run([
                "docker", "run", "--rm",
                "-v", f"{repo_path}:/repo",
                "-v", f"{base}:/out",
                "bridgecrew/checkov",
                "-d", "/repo",
                "--framework", "dockerfile",
                "-o", "json"
            ],
            stdout=f,
            stderr=subprocess.DEVNULL,
            timeout=300
            )
        except TimeoutExpired:
            return output

    return output

def run_kics(repo_path, repo_name):
    today = datetime.now().strftime("%Y-%m-%d")
    base = os.path.abspath(f"data/scans/{today}")
    os.makedirs(base, exist_ok=True)

    output_file = f"{repo_name}_kics.json"
    full_path = f"{base}/{output_file}"

    try:
        subprocess.run([
            "docker", "run", "--rm",
            "-v", f"{repo_path}:/path",
            "-v", f"{base}:/out",
            "checkmarx/kics",
            "scan",
            "-p", "/path",
            "--report-formats", "json",
            "--output-path", "/out",
            "--output-name", f"{repo_name}_kics"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)

    except TimeoutExpired:
        return None

    if os.path.exists(full_path):
        return full_path

    return None

# ---------------- NORMALIZE -------------------
def normalize_severity(risk):
    mapping = {
        "info": "low",
        "trace": "low"
    }
    return mapping.get(risk, risk)

def normalize(path):
    data = json.load(open(path))
    findings = []

    for f in data:
        findings.append({
            "type": "secret",
            "tool": "gitleaks",
            "rule": f.get("RuleID"),
            "file": f.get("File") or "unknown",
            "line": f.get("StartLine"),
            "value": (f.get("Secret")[:6] + "****") if f.get("Secret") else "",
            "confidence": 0.7
        })

    return findings

def normalize_trufflehog(path):
    findings = []

    with open(path) as f:
        for line in f:
            try:
                j = json.loads(line)

                file = j.get("SourceMetadata", {}) \
                        .get("Data", {}) \
                        .get("Filesystem", {}) \
                        .get("file") or "unknown"

                # 🔥 path normalize
                file = file.replace("/tmp/repo/", "")

                findings.append({
                    "type": "secret",
                    "tool": "trufflehog",
                    "rule": j.get("DetectorName"),
                    "file": file,
                    "value": (j.get("Raw") or "").strip().replace("\n", "")[:40] + "...",
                    "confidence": 0.6
                })

            except:
                pass

    return findings

def normalize_checkov(path):
    findings = []

    try:
        data = json.load(open(path))
    except:
        return findings

    if isinstance(data, list):
        blocks = data
    else:
        blocks = [data]

    for block in blocks:
        results = block.get("results", {})
        failed = results.get("failed_checks", [])

        for r in failed:
            severity = normalize_severity(
                (r.get("severity") or "MEDIUM").lower()
            )
            file_path = (r.get("file_path") or "").replace("/tmp/repo/", "")

            findings.append({
                "type": "iac",
                "tool": "checkov",
                "rule": r.get("check_name"),
                "file": file_path,
                "value": r.get("resource"),
                "confidence": 0.9,
                "risk": severity,
                "source": "static"
            })

    return findings

def normalize_kics(path):
    findings = []

    data = json.load(open(path))

    for q in data.get("queries", []):

        severity = normalize_severity(
            (q.get("severity") or "MEDIUM").lower()
        )

        for f in q.get("files", []):

            file_path = f.get("file_name", "").replace("../../path/", "")

            findings.append({
                "type": "iac",
                "tool": "kics",
                "rule": q.get("query_name"),
                "file": file_path,
                "value": f.get("search_key") or f.get("expected_value"),
                "confidence": 0.9,
                "risk": severity,
                "source": "static"
            })

    return findings

# ---------------- CONTEXT DETECTION ----------------
def detect_context(repo_path):
    ctx = {
        "languages": set(),
        "has_docker": False,
        "has_iac": False,
        "env": "unknown"
    }

    for root, dirs, files in os.walk(repo_path):
        for f in files:
            f_lower = f.lower()

            if f_lower.endswith(".py"):
                ctx["languages"].add("python")
            elif f_lower.endswith(".js"):
                ctx["languages"].add("javascript")

            if f_lower == "dockerfile":
                ctx["has_docker"] = True

            if f_lower in ["main.tf", "terraform.tfvars"]:
                ctx["has_iac"] = True

            if f_lower.endswith((".yaml", ".yml")):
                ctx["has_iac"] = True

            if f_lower in [".env", ".env.prod"]:
                ctx["env"] = "prod"
            elif f_lower in [".env.dev"]:
                ctx["env"] = "dev"

    return ctx

# ---------------- CONTEXT RİSK DETECTİON ----------------

def max_risk(r1, r2):
    order = ["low", "medium", "high", "critical"]
    return order[max(order.index(r1), order.index(r2))]

def apply_context_adjustment(f, context):

    file = (f.get("file") or "").lower()

    # test / mock düşür
    if any(x in file for x in ["test", "mock", "example"]):
        f["risk"] = "low"

    # dev ortam
    if context["env"] == "dev" and f["type"] == "secret":
        if f["risk"] in ["high", "critical"]:
            f["risk"] = "medium"

    # prod ortam
    if context["env"] == "prod" and f["type"] == "secret":
        if f["risk"] == "high":
            f["risk"] = "critical"

    return f

# ---------------- DUPLİCATES ------------------
def dedupe(findings):
    uniq = {}

    for f in findings:
        raw = (
            (f.get("value") or "") +
            (f.get("rule") or "") +
            (f.get("file") or "") +
            str(f.get("line") or "")
        )
        key = hashlib.md5(raw.encode()).hexdigest()

        if key not in uniq:
            uniq[key] = f
            uniq[key]["count"] = 1
            uniq[key]["tools"] = [f.get("tool", "unknown")]
        else:
            uniq[key]["count"] += 1
            uniq[key]["tools"].append(f.get("tool", "unknown"))
            uniq[key]["tools"] = list(set(uniq[key]["tools"]))
            # 🔥 multi-tool boost
            if len(set(uniq[key]["tools"])) > 1:
                uniq[key]["confidence"] = min(
                    uniq[key]["confidence"] + 0.2, 1.0
                )

    return list(uniq.values())

# ---------------- REPO GENERAL SCORE ----------
def calculate_score(findings):

    weights = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1
    }

    total = 0

    max_possible = sum(
        min(f.get("count", 1), 5) * 10 * (1.5 if f["type"] == "secret" else 1.0)
        for f in findings
        )

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for f in findings:
        risk = f.get("risk", "low")

        # 🔥 normalize severity
        severity_map = {
            "info": "low",
            "trace": "low"
        }
        risk = severity_map.get(risk, risk)

        if risk not in ["critical", "high", "medium", "low"]:
            risk = "low"

        w = weights.get(risk, 1)

        count = f.get("count", 1)

        type_weight = {
            "secret": 1.5,
            "iac": 1.0
        }

        total += w * min(count, 5) * type_weight.get(f["type"], 1)

        summary[risk] += 1

    score = int((total / max_possible) * 100) if max_possible else 0
    score = min(100, score)

    if score >= 80:
        label = "critical"
    elif score >= 60:
        label = "high"
    elif score >= 30:
        label = "medium"
    else:
        label = "low"

    by_tool = {}

    for f in findings:
        t = f["tool"]
        by_tool[t] = by_tool.get(t, 0) + 1

    risk_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    top = sorted(
        findings,
        key=lambda x: (risk_order.get(x["risk"], 1), x["confidence"]),
        reverse=True
    )[:5]

    return {
        "score": score,
        "risk": label,
        "counts": summary,   # 🔥 isim değişti
        "by_tool": by_tool,
        "top_findings": top
    }

# ---------------- POLİCY AS CODE --------------
def evaluate_policies(findings):

    results = []

    for f in findings:
        for p in POLICIES:
            try:
                if p["condition"](f):
                    results.append({
                        "policy_id": p["id"],
                        "policy_name": p["name"],
                        "severity": p["action"],
                        "finding": f["rule"],
                        "file": f["file"]
                    })
            except:
                pass

    # overall decision
    decision = "PASS"

    if any(r["severity"] == "FAIL" for r in results):
        decision = "FAIL"
    elif any(r["severity"] == "WARN" for r in results):
        decision = "WARN"

    return {
        "decision": decision,
        "violations": results
    }

# ---------------- HISTORY ---------------------
def save_history(repo_name, score):

    path = "data/history.json"

    if os.path.exists(path):
        data = json.load(open(path))
    else:
        data = {}

    data.setdefault(repo_name, [])

    data[repo_name].append({
        "date": datetime.now().isoformat(),
        "score": score["score"]
    })

    with open(path, "w") as f:
        json.dump(data, f, indent=2)

# ---------------- DETECT_DRIFT ----------------
def detect_drift(repo_name, current_score):

    path = "data/history.json"

    if not os.path.exists(path):
        return None

    data = json.load(open(path))

    history = data.get(repo_name, [])

    if len(history) < 2:
        return None

    prev = history[-2]["score"]
    curr = current_score["score"]

    diff = curr - prev

    if diff > 20:
        return {
            "type": "risk_increase",
            "message": f"Risk {prev} → {curr} yükseldi 🚨"
        }

    if diff < -20:
        return {
            "type": "risk_decrease",
            "message": f"Risk {prev} → {curr} düştü ✅"
        }

    return None

# ---------------- PIPELINE --------------------
def run_pipeline(repo_url):

    repo_name = repo_url.split("/")[-1].replace(".git", "")
    update_status(repo_name, "clone")

  

    repo_path = "/tmp/repo"
    subprocess.run(["rm", "-rf", repo_path])

    # 🔽 repo clone
    subprocess.run(
        ["git", "clone", "--depth", "1", "--single-branch", repo_url, repo_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=300
    )

    print(f"[SCAN] {repo_name} başladı")

    # 🔥 CONTEXT
    context = detect_context(repo_path)
    print(f"[CONTEXT] {context}")

    # 🔽 multi-tool scan
    # 🔥 TOOL SELECTION
    tools = ["gitleaks", "trufflehog"]

    if context["has_docker"] or context["has_iac"]:
        tools += ["checkov", "kics"]

    print("TOOLS:", tools)

    raw1 = raw2 = raw3 = raw4 = None

    if "gitleaks" in tools:
        update_status(repo_name, "scan_gitleaks")
        time.sleep(0.5)
        raw1 = run_gitleaks(repo_path, repo_name)

    if "trufflehog" in tools:
        update_status(repo_name, "scan_trufflehog")
        time.sleep(0.5)
        raw2 = run_trufflehog(repo_path, repo_name)

    if "checkov" in tools:
        update_status(repo_name, "scan_checkov")
        time.sleep(0.5)
        raw3 = run_checkov(repo_path, repo_name)

    if "kics" in tools:
        update_status(repo_name, "scan_kics")
        time.sleep(0.5)
        raw4 = run_kics(repo_path, repo_name)

    findings = []

    if raw1:
        findings += normalize(raw1)

    if raw2:
        findings += normalize_trufflehog(raw2)

    if raw3:
        findings += normalize_checkov(raw3)

    if raw4:
        findings += normalize_kics(raw4)

    print("[NORMALIZE] tamamlandı")
    update_status(repo_name, "normalize")

    # 🔽 duplicate temizle (aynı bulguları birleştir)
    findings = dedupe(findings)
    print("[DEDUPE] tamamlandı")

    # 🔽 tool güven ağırlıkları
    tool_weight = {
        "gitleaks": 1.0,
        "trufflehog": 0.9,
        "kics": 0.85,
        "checkov": 0.85
    }

    update_status(repo_name, "ai")
    # 🔽 AI + confidence + risk enrich
    for f in findings:
        # 🔥 CATEGORY
        file = (f.get("file") or "").lower()
        rule = (f.get("rule") or "").lower()

        # 🔥 IaC file detection
        # 🔥 STRICT IaC detection (sadece file üzerinden)
        if file.endswith(".tf") or file.endswith(".yaml") or file.endswith(".yml") or "dockerfile" in file:
            f["category"] = "IAC"

        elif f["type"] == "secret" and file.endswith(".tf"):
            f["category"] = "IAC-SECRET"

        # 🔥 Default
        elif f["type"] == "secret":
            f["category"] = "SECRET"

        else:
            f["category"] = "IAC"

        # 🔥 ATTACK SCENARIO
        rule = (f.get("rule") or "").lower()

        if "aws" in rule:
            f["attack_scenario"] = "IAM misuse / account takeover"

        elif "terraform" in rule or "tf" in rule:
            f["attack_scenario"] = "infrastructure compromise"

        elif "password" in rule:
            f["attack_scenario"] = "credential reuse / lateral movement"

        elif "api" in rule:
            f["attack_scenario"] = "service abuse / unauthorized access"

        else:
            f["attack_scenario"] = "potential security risk"
                
        # 🔥 CONTEXT HINT EKLE (BURAYA)
        rule = (f.get("rule") or "").lower()

        if "private" in rule and "key" in rule:
            f["context_hint"] = "cryptographic secret exposure"

        elif "api" in rule or "apikey" in rule:
            f["context_hint"] = "service authentication risk"

        elif "token" in rule:
            f["context_hint"] = "access token exposure"

        elif "password" in rule:
            f["context_hint"] = "hardcoded credential"

        if f["type"] == "secret":
            risk, conf = ai_analyze(f)
            f["risk"] = risk
            f["confidence"] = max(f["confidence"], conf)

        f["confidence"] = min(
            f["confidence"] * tool_weight.get(f["tool"], 1),
            1.0
        )

        finding_tools = f.get("tools", [])

        if f["type"] == "secret":

            if len(set(finding_tools)) > 1:
                f["risk"] = max_risk(f["risk"], "high")
                f["confidence"] = min(f["confidence"] + 0.2, 1.0)

            elif f.get("count", 1) > 5:
                f["risk"] = max_risk(f["risk"], "high")

            elif f.get("count", 1) > 3:
                f["risk"] = max_risk(f["risk"], "medium")

        # ✅ doğru yer
        f = apply_context_adjustment(f, context)

    print("[AI] analiz tamamlandı")

    update_status(repo_name, "score")
    # 🔽 skor hesapla
    score = calculate_score(findings)
    print("[SCORE] hesaplandı")

    # 🔥 EXPLAINABILITY
    top_rules = set([f["rule"] for f in score["top_findings"]])

    for f in findings:
        if f["rule"] in top_rules:
            explanation = explain_finding(f)
            f.update(explanation)

    print("[EXPLAIN] tamamlandı")


    update_status(repo_name, "policy")

    # 🔽 policy engine (fail / warn)
    policy = evaluate_policies(findings)
    print("[POLICY] değerlendirildi")
    # 🔥 FAIL REASON
    fail_reason = None

    for f in findings:
        if f.get("risk") == "critical":
            fail_reason = f"Critical issue: {f.get('rule')} in {f.get('file')}"
            break
    # =========================
    # 🔥 BURASI YENİ EKLEDİĞİMİZ KISIM
    # =========================

    # 👉 önce eski dataya bak → drift hesapla
    drift = detect_drift(repo_name, score)

    # 👉 sonra bu scan'i history'ye yaz
    save_history(repo_name, score)

    # =========================

    # 🔽 output kaydet
    today = datetime.now().strftime("%Y-%m-%d")
    base = os.path.abspath(f"data/scans/{today}")
    os.makedirs(base, exist_ok=True)

    final_path = f"{base}/{repo_name}_final.json"

    with open(final_path, "w") as f:
        json.dump({
            "repo": repo_name,
            "summary": score,
            "policy": policy,
            "fail_reason": fail_reason,   # 🔥 BURAYA
            "drift": drift,
            "findings": findings
        }, f, indent=2)

    update_status(repo_name, "done")
    print(f"[DONE] {repo_name} tamamlandı")

    return {
        "repo": repo_name,
        "summary": score,
        "policy": policy,
        "fail_reason": fail_reason,   # 🔥 EKLE
        "drift": drift,
        "findings": findings
    }

# ---------------- GET REPORT --------------------
def generate_pdf(report_data, output_path):
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(output_path)

    elements = []

    summary = report_data["summary"]
    policy = report_data["policy"]

    # TITLE
    elements.append(Paragraph(f"<b>Security Scan Report</b>", styles["Title"]))
    elements.append(Spacer(1, 12))

    # SUMMARY
    elements.append(Paragraph(f"Score: {summary['score']}", styles["Normal"]))
    elements.append(Paragraph(f"Risk Level: {summary['risk']}", styles["Normal"]))
    elements.append(Spacer(1, 12))

    # POLICY
    elements.append(Paragraph(f"Policy Decision: {policy['decision']}", styles["Normal"]))
    elements.append(Spacer(1, 12))

    # TOP FINDINGS
    elements.append(Paragraph("<b>Top Findings</b>", styles["Heading2"]))

    for f in summary["top_findings"]:
        elements.append(Paragraph(f"{f['rule']} ({f['risk']})", styles["Normal"]))

    elements.append(Spacer(1, 12))

    # DETAILED FINDINGS
    elements.append(Paragraph("<b>Findings Detail</b>", styles["Heading2"]))

    for f in report_data["findings"][:20]:  # limit koy
        elements.append(Paragraph(f"<b>{f['rule']}</b>", styles["Normal"]))
        elements.append(Paragraph(f"File: {f['file']}", styles["Normal"]))
        elements.append(Paragraph(f"Risk: {f['risk']}", styles["Normal"]))

        if "why_risky" in f:
            elements.append(Paragraph(f"Why: {f['why_risky']}", styles["Normal"]))

        elements.append(Spacer(1, 10))

    doc.build(elements)





SCAN_STATUS = {}

# ---------------- FRONTEND --------------------


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# 🔒 thread-safe state
SCAN_STATUS = {}
SCAN_HISTORY = {}
lock = Lock()


def update_status(repo: str, step: str):
    with lock:
        SCAN_STATUS[repo] = step

        # duplicate step engelle
        history = SCAN_HISTORY.setdefault(repo, [])
        if not history or history[-1] != step:
            history.append(step)


# ---------------- STATUS ----------------
@app.get("/status/{repo}")
def get_status(repo: str):
    with lock:
        return {
            "step": SCAN_STATUS.get(repo, "idle"),
            "history": SCAN_HISTORY.get(repo, [])
        }


# ---------------- RESULT ----------------
@app.get("/latest/{repo}")
def latest(repo: str):
    today = datetime.now().strftime("%Y-%m-%d")
    path = f"data/scans/{today}/{repo}_final.json"

    if not os.path.exists(path):
        return {"status": "not_ready"}

    with open(path) as f:
        return json.load(f)

# ---------------- REPORT ----------------
@app.get("/report/{repo}")
def download_report(repo: str):

    today = datetime.now().strftime("%Y-%m-%d")
    json_path = f"data/scans/{today}/{repo}_final.json"

    if not os.path.exists(json_path):
        return {"error": "Report not ready"}

    with open(json_path) as f:
        data = json.load(f)

    pdf_path = f"data/scans/{today}/{repo}_report.pdf"

    generate_pdf(data, pdf_path)

    return FileResponse(pdf_path, filename=f"{repo}_report.pdf")


# ---------------- SCAN ----------------
@app.post("/scan")
def scan(repo_url: str, bg: BackgroundTasks):

    repo_name = repo_url.split("/")[-1].replace(".git", "")

    # reset state
    with lock:
        SCAN_STATUS[repo_name] = "clone"
        SCAN_HISTORY[repo_name] = ["clone"]

    # async run
    bg.add_task(run_pipeline, repo_url)

    return {
        "status": "started",
        "repo": repo_name
    }
    bg.add_task(run_pipeline, repo_url)
    return {"status": "started"}