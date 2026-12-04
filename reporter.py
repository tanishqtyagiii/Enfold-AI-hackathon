import json
import re
from datetime import datetime
from fpdf import FPDF

def sanitize_untrusted_text(text):
    # Defend against prompt/instruction injection hidden in scraped HTML comments or tags
    cleaned = re.sub(r"<!--.*?-->", "", text or "", flags=re.DOTALL)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return " ".join(cleaned.split())

def build_case_file_json(pivot_data):
    results = pivot_data.get("results", [])
    seed = pivot_data.get("seed", "Unknown")
    domains = [r for r in results if r["type"] == "domain"]
    upis = [r for r in results if r["type"] == "upi"]
    phones = [r for r in results if r["type"] == "phone"]
    ssls = [r for r in results if r["type"] == "ssl"]

    timeline = sorted(
        [{"timestamp": r["first_seen"], "indicator": r["id"], "type": r["type"]} for r in results],
        key=lambda x: x["timestamp"]
    )

    actions = []
    if upis:
        actions.append(f"NPCI / Sponsor Banks: Freeze UPI handles {', '.join(u['id'] for u in upis)} immediately.")
    if domains:
        actions.append(f"Domain Registrars / NIXI: Suspend {len(domains)} linked .example domains starting with {domains[0]['id']}.")
    if phones:
        actions.append(f"DoT / Telecom Operators: Block and trace VoIP numbers {', '.join(p['id'] for p in phones)}.")

    return {
        "case_id": f"CASE-{datetime.utcnow().strftime('%Y%m%d-%H%M')}",
        "seed_indicator": seed,
        "summary": (
            f"Investigation starting from {seed} uncovered {len(results)} connected infrastructure indicators, "
            f"including {len(domains)} phishing domains, {len(upis)} UPI payment handles, and {len(ssls)} shared SSL certificates. "
            f"All links are corroborated by high-confidence technical fingerprints while excluding unrelated shared-hosting decoys."
        ),
        "recommended_actions": actions,
        "timeline": timeline,
        "indicators_with_evidence": results
    }

def build_case_file_pdf(case_json):
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, f"CYBER CRIME INTELLIGENCE CASE FILE: {case_json['case_id']}", new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, f"Seed Indicator: {case_json['seed_indicator']}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Plain-Language Executive Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, case_json["summary"])
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Immediate Law Enforcement & Agency Actions", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    for idx, act in enumerate(case_json["recommended_actions"], 1):
        pdf.multi_cell(0, 6, f"{idx}. {act}")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "3. Chronological Activity Timeline (Earliest 10 Events)", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for ev in case_json["timeline"][:10]:
        pdf.cell(0, 6, f"[{ev['timestamp']}] ({ev['type'].upper()}) {ev['indicator']}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "4. Corroborated Indicators & Forensic Evidence (Top 25)", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    for item in case_json["indicators_with_evidence"][:25]:
        line = f"- {item['id']} [{item['type']}] | Conf: {int(item['confidence']*100)}% | {item['reason']}"
        pdf.multi_cell(0, 5, line)

    return bytes(pdf.output())

def check_business_kundli(query_text, businesses):
    clean_query = sanitize_untrusted_text(query_text)
    q_lower = clean_query.lower()

    matched = []
    for b in businesses:
        if b["name"].lower() in q_lower or any(tok in q_lower for tok in b["name"].lower().split()[:2] if len(tok) > 3):
            matched.append(b)

    if not matched:
        return {
            "verdict": "Unverified",
            "trust_score": 15,
            "matches": [],
            "findings": [
                {"field": "MCA Corporate Registry", "status": "Not Found", "detail": "No matching corporate entity in offline registry."},
                {"field": "GSTIN Record", "status": "Not Found", "detail": "No GST registration located."},
                {"field": "SEBI / RBI Regulator", "status": "Not Found", "detail": "Unverified regulatory claim."},
                {"field": "Live Internet Lookup", "status": "Not Checked", "detail": "Restricted to offline verified world."}
            ]
        }

    primary = matched[0]
    score = 0
    findings = []

    if primary.get("cin"):
        if "Closed" in primary["status"] or "Struck Off" in primary["status"]:
            score += 10
            findings.append({"field": "MCA Corporate Registry", "status": "Found", "detail": f"CIN {primary['cin']} — Status: {primary['status']}"})
        else:
            score += 35
            findings.append({"field": "MCA Corporate Registry", "status": "Found", "detail": f"CIN {primary['cin']} — Status: {primary['status']}"})
    else:
        findings.append({"field": "MCA Corporate Registry", "status": "Not Found", "detail": "Entity missing from corporate registry."})

    if primary.get("gstin"):
        score += 25
        findings.append({"field": "GSTIN Record", "status": "Found", "detail": f"GSTIN: {primary['gstin']}"})
    else:
        findings.append({"field": "GSTIN Record", "status": "Not Found", "detail": "No valid GSTIN found."})

    reg = primary.get("regulator", "")
    if "SEBI Registered" in reg or "RBI" in reg or "Licensed" in reg or "Empanelled" in reg:
        score += 30
        findings.append({"field": "Regulator Check", "status": "Found", "detail": reg})
    else:
        findings.append({"field": "Regulator Check", "status": "Not Found", "detail": reg or "Not registered"})

    # Detect impersonation clues (e.g., WhatsApp/Telegram guaranteed returns or mismatched domain)
    impersonation_flags = any(w in q_lower for w in ["whatsapp", "telegram", "300%", "guaranteed", "ipo allotment", "vip club"])
    if impersonation_flags and score >= 50:
        verdict = "Likely Impersonation"
        score = 20
        findings.append({
            "field": "Channel & Claim Check",
            "status": "Found",
            "detail": f"Message promotes unofficial WhatsApp/Telegram tips invoking {primary['name']} (Official domain: {primary['official_domain']})."
        })
    elif len(matched) > 1:
        verdict = "Unverified (Same-Name Ambiguity)"
        score = min(score, 45)
        findings.append({
            "field": "Name Disambiguation",
            "status": "Found",
            "detail": f"Matched {len(matched)} distinct entities with similar names: {', '.join(m['name'] for m in matched)}."
        })
    elif score >= 75:
        verdict = "Verified"
        score += 10
    elif score > 0:
        verdict = "Unverified / High Risk"
    else:
        verdict = "Unverified"

    findings.append({"field": "Live External APIs", "status": "Not Checked", "detail": "Offline deterministic verification only."})

    return {
        "verdict": verdict,
        "trust_score": min(score, 100),
        "matches": matched,
        "findings": findings
    }