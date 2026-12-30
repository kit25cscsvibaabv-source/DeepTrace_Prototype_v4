# DeepTrace v0.4

An educational digital-forensics prototype for multi-source event review. It parses CSV, JSON, LOG and TXT records, builds a chronological timeline, creates rule-based cross-source relationship links, highlights basic evidence gaps, calculates SHA-256 hashes and exports a JSON investigation summary.

## Run on Windows (VS Code)
1. Open this folder in VS Code.
2. Terminal → New Terminal.
3. Create an environment: `py -m venv .venv`
4. Install: `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`
5. Run: `.\.venv\Scripts\python.exe app.py`
6. Visit `http://127.0.0.1:5000` and click **Load sample investigation**.

## Supported common fields
Timestamp: `timestamp`, `time`, `@timestamp`, `datetime`
Event: `event`, `action`, `message`, `activity`
User: `user`, `username`, `account`
IP: `ip`, `src_ip`, `source_ip`
Resource: `resource`, `file`, `path`

## v0.4 features
- Multiple evidence file upload.
- UTC-normalised chronological event timeline.
- SHA-256 hashes of uploaded file bytes.
- Rule-based cross-source links when records share user or IP within ten minutes.
- Relationship graph with observed event nodes and inferred relationship edges.
- Direct-observation versus inferred-relationship labels.
- JSON investigation report download.

## Important limitations
- This is a prototype, not a production DFIR platform.
- The graph is based on simple shared-identifier and time-window rules.
- A relationship edge does not establish causation, attribution or malicious intent.
- Link labels are not calibrated probabilities or statistically validated confidence scores.
- Detection uses transparent starter heuristics, not a trained or validated AI model.
- SHA-256 hashes identify file bytes processed in this run; they do not independently establish chain of custody.
- Use synthetic, public or explicitly authorised logs only. Preserve originals separately.
- Before deployment, add authentication, access controls, secure evidence storage, robust parsers, audit logging, secret management and disable Flask debug mode.

## Research validation milestones
- Build labelled scenarios with known event relationships.
- Measure correlation precision and recall.
- Test false links caused by shared NAT addresses or reused usernames.
- Evaluate missing/conflicting timestamp handling.
- Compare with timestamp-only and rule-only baselines.
- Develop calibrated confidence only after collecting suitable validation data.


## Interactive event inspector (v0.4)
Select an event card in the visual relationship graph (or focus it and press Enter/Space) to inspect its source file, line number, timestamp, user, IP, resource, parsed raw record, and all rule-based connected events. The inspector labels records as observed and links as inferred; links are not proof of causation.
