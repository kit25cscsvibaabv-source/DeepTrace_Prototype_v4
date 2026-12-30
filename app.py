from flask import Flask, render_template, request, send_file, flash
from werkzeug.utils import secure_filename
from pathlib import Path
from datetime import datetime, timezone, timedelta
from collections import defaultdict
import csv, json, re, hashlib, uuid, io

app = Flask(__name__)
app.secret_key = "replace-with-a-random-secret-before-sharing"
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED = {".csv", ".json", ".log", ".txt"}
MAX_FILE_BYTES = 10 * 1024 * 1024
WINDOW_MINUTES = 10


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def parse_time(value):
    if not value:
        return None
    value = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def normalise(row, source, line_no, file_hash):
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    timestamp = (lowered.get("timestamp") or lowered.get("time") or
                 lowered.get("@timestamp") or lowered.get("datetime"))
    event = (lowered.get("event") or lowered.get("action") or
             lowered.get("message") or lowered.get("activity") or "")
    user = lowered.get("user") or lowered.get("username") or lowered.get("account") or ""
    ip = lowered.get("ip") or lowered.get("src_ip") or lowered.get("source_ip") or ""
    resource = lowered.get("resource") or lowered.get("file") or lowered.get("path") or ""
    warnings = []
    dt = parse_time(timestamp)
    if not dt:
        warnings.append("Missing or unparseable timestamp")
    if not user and not ip:
        warnings.append("No user or IP identifier")
    return {
        "id": str(uuid.uuid4())[:8],
        "timestamp": str(timestamp or ""),
        "dt": dt,
        "event": str(event),
        "user": str(user),
        "ip": str(ip),
        "resource": str(resource),
        "source": source,
        "line": line_no,
        "file_hash": file_hash,
        "raw": json.dumps(row, ensure_ascii=False, default=str),
        "warnings": warnings
    }


def parse_bytes(data, filename):
    file_hash = sha256_bytes(data)
    suffix = Path(filename).suffix.lower()
    records = []
    if suffix == ".csv":
        text = data.decode("utf-8-sig", errors="replace")
        for line_no, row in enumerate(csv.DictReader(io.StringIO(text)), start=2):
            records.append(normalise(row, filename, line_no, file_hash))
    elif suffix == ".json":
        payload = json.loads(data.decode("utf-8", errors="replace"))
        if isinstance(payload, dict):
            payload = payload.get("events", [payload])
        if isinstance(payload, list):
            for line_no, row in enumerate(payload, start=1):
                if isinstance(row, dict):
                    records.append(normalise(row, filename, line_no, file_hash))
    else:
        text = data.decode("utf-8", errors="replace")
        for line_no, line in enumerate(text.splitlines(), start=1):
            match = re.search(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?", line)
            timestamp = match.group(0) if match else ""
            records.append(normalise({"timestamp": timestamp, "message": line}, filename, line_no, file_hash))
    return records, file_hash



def correlate(events):
    """Create explainable cross-source event relationships."""

    valid = sorted(
        [e for e in events if e["dt"]],
        key=lambda e: e["dt"]
    )

    edges = []

    for i, left in enumerate(valid):
        for right in valid[i + 1:]:

            delta = (right["dt"] - left["dt"]).total_seconds()

            if delta > WINDOW_MINUTES * 60:
                break

            if left["source"] == right["source"]:
                continue

            shared = []

            if left["user"] and left["user"] == right["user"]:
                shared.append("same user")

            if left["ip"] and left["ip"] == right["ip"]:
                shared.append("same IP")

            if shared:
                strength = (
                    "Stronger link"
                    if len(shared) == 2
                    else "Limited link"
                )

                edges.append({
                    "source": left["id"],
                    "target": right["id"],
                    "source_label": left["event"] or "Unnamed event",
                    "target_label": right["event"] or "Unnamed event",
                    "reason": (
                        " and ".join(shared)
                        + f"; within {WINDOW_MINUTES} minutes"
                    ),
                    "strength": strength,
                    "minutes_apart": round(delta / 60, 1)
                })

    return edges
def analyse(events):
    findings = []

    def get_severity(score):
        if score >= 85:
            return "Critical"
        elif score >= 65:
            return "High"
        elif score >= 40:
            return "Medium"
        return "Low"

    terms = (
        "failed login", "login failed", "permission denied",
        "access denied", "privilege", "malware", "suspicious",
        "unauthorised", "unauthorized"
    )

    # 1. Detect security-related keywords
    for e in events:
        message = e["event"].lower()

        if any(term in message for term in terms):

            if "malware" in message:
                score = 90
                reason = "Malware-related keyword detected."
            elif "failed login" in message or "login failed" in message:
                score = 65
                reason = "Failed login activity detected."
            elif "permission denied" in message or "access denied" in message:
                score = 45
                reason = "Access restriction event detected."
            else:
                score = 40
                reason = "Event text contains a security-relevant keyword."

            findings.append({
                "severity": get_severity(score),
                "risk_score": score,
                "category": "Security keyword",
                "reason": reason,
                "event": e,
                "basis": "Direct observation: event text"
            })

    # 2. Detect repeated failed logins within a time window
    failures = defaultdict(list)

    LOGIN_WINDOW_MINUTES = 10
    MIN_FAILED_ATTEMPTS = 3

    for e in events:
        msg = e["event"].lower()

        if "failed login" in msg or "login failed" in msg:
            if e["dt"] is not None:
                key = e["user"] or e["ip"] or "unknown"
                failures[key].append(e)

    for key, rows in failures.items():
        rows.sort(key=lambda e: e["dt"])

        start = 0

        for end in range(len(rows)):
            while (
                rows[end]["dt"] - rows[start]["dt"]
            ).total_seconds() > LOGIN_WINDOW_MINUTES * 60:
                start += 1

            window_rows = rows[start:end + 1]

            if len(window_rows) >= MIN_FAILED_ATTEMPTS:
                score = min(65 + (len(window_rows) - 3) * 10, 100)

                findings.append({
                    "severity": get_severity(score),
                    "risk_score": score,
                    "category": "Repeated failed logins",
                    "reason": (
                        f"{len(window_rows)} failed-login events "
                        f"for {key} within {LOGIN_WINDOW_MINUTES} minutes."
                    ),
                    "event": window_rows[-1],
                    "basis": "Direct observations grouped by shared user or IP"
                })

                break

    # 3. Detect evidence quality issues
    for e in events:
        if e["warnings"]:
            findings.append({
                "severity": "Low",
                "risk_score": 20,
                "category": "Evidence gap",
                "reason": "; ".join(e["warnings"]),
                "event": e,
                "basis": "Record completeness check"
            })

    # 4. Detect cross-source relationships
    edges = correlate(events)

    for edge in edges:
        right = next(e for e in events if e["id"] == edge["target"])
        left = next(e for e in events if e["id"] == edge["source"])

        findings.append({
            "severity": "Medium",
            "risk_score": 40,
            "category": "Cross-source relationship",
            "reason": edge["reason"] + ". This indicates a relationship for review, not causation.",
            "event": right,
            "related_event": left,
            "basis": "Inferred relationship from shared identifiers and time proximity"
        })

    # 5. Sort events chronologically
    events.sort(
        key=lambda e: (
            e["dt"] is None,
            e["dt"] or datetime.max.replace(tzinfo=timezone.utc)
        )
    )
    # 6. Prepare graph nodes
    nodes = [{
        "id": e["id"],
        "label": (e["event"] or "Unnamed event")[:42],
        "event": e["event"],
        "resource": e["resource"],
        "raw": e["raw"],
        "source": e["source"],
        "line": e["line"],
        "timestamp": e["timestamp"] or "Unknown",
        "user": e["user"],
        "ip": e["ip"],
        "warnings": e["warnings"],
        "observed": True
    } for e in events]

    return events, findings, nodes, edges



def process_uploads(uploaded_files):
    events, file_records, errors = [], [], []
    for uploaded in uploaded_files:
        if not uploaded or not uploaded.filename:
            continue
        filename = secure_filename(uploaded.filename)
        if Path(filename).suffix.lower() not in ALLOWED:
            errors.append(f"Skipped unsupported file: {filename}")
            continue
        data = uploaded.read()
        if len(data) > MAX_FILE_BYTES:
            errors.append(f"Skipped {filename}: exceeds 10 MB.")
            continue
        try:
            rows, digest = parse_bytes(data, filename)
            events.extend(rows)
            file_records.append({"name": filename, "sha256": digest, "count": len(rows)})
        except Exception as exc:
            errors.append(f"Could not parse {filename}: {exc}")
    return events, file_records, errors


def render_results(events, file_records, errors):
    events, findings, nodes, edges = analyse(events)
    report_data = {
        "project": "DeepTrace",
        "version": "0.5",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "events_parsed": len(events),
            "findings_for_review": len(findings),
            "evidence_files": len(file_records),
            "relationship_edges": len(edges)
        },
        "evidence_files": file_records,
        "findings": [{
    "severity": f["severity"],
    "risk_score": f["risk_score"],
    "category": f["category"],
    "reason": f["reason"],
    "basis": f["basis"],
    "evidence": {
        "source": f["event"]["source"],
        "line": f["event"]["line"],
        "timestamp": f["event"]["timestamp"],
        "event": f["event"]["event"],
        "user": f["event"]["user"],
        "ip": f["event"]["ip"]
    }
} for f in findings],
        "events": [{
            "timestamp": e["timestamp"], "event": e["event"], "user": e["user"],
            "ip": e["ip"], "source": e["source"], "line": e["line"],
            "warnings": e["warnings"]
        } for e in events],
        "relationships": edges,
        "limitations": [
            "Correlation is based on shared user/IP identifiers within a configured time window.",
            "Relationships do not establish causation or malicious intent.",
            "Review labels and link-strength labels are not calibrated probabilities.",
            "Human verification is required; this prototype is not a production forensic tool."
        ]
    }
    return render_template("results.html", events=events, findings=findings,
                           file_records=file_records, errors=errors,
                           nodes=nodes, edges=edges, report_json=json.dumps(report_data))


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        events, file_records, errors = process_uploads(request.files.getlist("files"))
        return render_results(events, file_records, errors)
    return render_template("index.html")


@app.route("/sample")
def sample():
    events, file_records, errors = [], [], []
    for filename in ("sample_events.csv", "sample_network.csv"):
        path = Path("sample_data") / filename
        rows, digest = parse_bytes(path.read_bytes(), filename)
        events.extend(rows)
        file_records.append({"name": filename, "sha256": digest, "count": len(rows)})
    return render_results(events, file_records, errors)


@app.route("/report", methods=["POST"])
def report():
    payload = request.form.get("report_data", "{}")
    response = app.response_class(payload, mimetype="application/json")
    response.headers["Content-Disposition"] = "attachment; filename=deeptrace_investigation_report.json"
    return response


@app.route("/health")
def health():
    return {"status": "ok", "app": "DeepTrace", "version": "0.5"}


if __name__ == "__main__":
    app.run(debug=True)
