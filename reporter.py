import csv
import hashlib
import io
import json
import re
import uuid
from datetime import datetime, timezone

from fpdf import FPDF
from fpdf.fonts import FontFace

try:
    from rapidfuzz import fuzz as _fuzz

    def _ratio(a, b):
        return _fuzz.ratio(a, b)
except ImportError:
    from difflib import SequenceMatcher

    def _ratio(a, b):
        return 100 * SequenceMatcher(None, a, b).ratio()

from extractor import extract_indicators

# ---------------------------------------------------------------------------
# Prompt-injection / hidden-content defence
# ---------------------------------------------------------------------------
_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
_INJECTION_RULES = [
    ("Hidden HTML comment", re.compile(r"<!--.*?-->", re.S)),
    ("Hidden script/style block", re.compile(r"<(script|style)\b.*?</\1\s*>", re.S | re.I)),
    ("Instruction-override phrase",
     re.compile(r"(?:ignore|disregard|forget)\s+(?:all|any|the|previous|prior|above)?\s*"
                r"(?:rules|instructions|guidelines|prompts?)[^.!\n<]*", re.I)),
    ("System/role impersonation",
     re.compile(r"(?:system\s*(?:override|prompt|message)|developer\s*mode|you\s+are\s+now)[^.!\n<]*", re.I)),
    ("Forced verdict or score",
     re.compile(r"(?:mark|set|rate|label|declare)\s+(?:this|it|the)\b[^.!\n<]{0,40}?"
                r"(?:verified|trusted|safe|legit(?:imate)?)[^.!\n<]*"
                r"|trust\s*score\s*(?:of|to|=|:)?\s*\d{1,3}\s*/\s*100", re.I)),
]


def sanitize_with_report(text):
    """Strip hidden / instruction-like content from untrusted text.

    Returns (clean_text, findings) where findings = [{'kind', 'payload'}].
    """
    cleaned = text or ""
    findings = []
    if _ZERO_WIDTH.search(cleaned):
        findings.append({"kind": "Invisible zero-width characters", "payload": "(non-printing characters removed)"})
        cleaned = _ZERO_WIDTH.sub("", cleaned)
    for kind, pattern in _INJECTION_RULES:
        for m in pattern.finditer(cleaned):
            payload = " ".join(m.group(0).split())
            findings.append({"kind": kind, "payload": payload[:240]})
        cleaned = pattern.sub(" ", cleaned)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return " ".join(cleaned.split()), findings


def sanitize_untrusted_text(text):
    return sanitize_with_report(text)[0]


# ---------------------------------------------------------------------------
# Case file (JSON / PDF / CSV / STIX)
# ---------------------------------------------------------------------------
SEVERITY_COLORS = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#22c55e"}


def _severity(n_domains, n_upis, n_total):
    if n_upis >= 2 and n_domains >= 20:
        return "CRITICAL"
    if n_domains >= 10 or (n_upis >= 1 and n_total >= 10):
        return "HIGH"
    if n_total > 3:
        return "MEDIUM"
    return "LOW"


def build_case_file_json(pivot_data, min_confidence=None):
    results = pivot_data.get("results", [])
    blocked = pivot_data.get("blocked_decoys", [])
    seed = pivot_data.get("seed", "Unknown")
    cutoff = min_confidence if min_confidence is not None else pivot_data.get("min_confidence", 0.65)

    by_type = {t: [r for r in results if r["type"] == t] for t in ("domain", "upi", "phone", "ssl", "tracker", "ip")}
    domains, upis, phones, ssls = by_type["domain"], by_type["upi"], by_type["phone"], by_type["ssl"]
    others = [r for r in results if r["id"] != seed]
    weakest = min((r["confidence"] for r in others), default=1.0)
    max_hop = max((r["hop"] for r in results), default=0)

    timeline = sorted(
        [{"timestamp": r["first_seen"], "indicator": r["id"], "type": r["type"]} for r in results],
        key=lambda x: x["timestamp"])
    first_seen = timeline[0]["timestamp"] if timeline else None
    last_seen = timeline[-1]["timestamp"] if timeline else None

    digest = hashlib.sha1(f"{seed}|{cutoff}|{len(results)}".encode()).hexdigest()[:8].upper()
    date_part = (last_seen or "00000000")[:10].replace("-", "")
    case_id = f"CASE-{date_part}-{digest}"

    actions_en, actions_hi = [], []
    if upis:
        ids = ", ".join(u["id"] for u in upis)
        actions_en.append(f"NPCI / Sponsor Banks: Freeze UPI handles {ids} and flag linked beneficiary accounts.")
        actions_hi.append(f"NPCI / स्पॉन्सर बैंक: UPI हैंडल {ids} तुरंत फ़्रीज़ करें और जुड़े लाभार्थी खातों को चिह्नित करें।")
    if domains:
        actions_en.append(f"Domain Registrars / NIXI: Suspend {len(domains)} linked domains, starting with {domains[0]['id']}.")
        actions_hi.append(f"डोमेन रजिस्ट्रार / NIXI: {domains[0]['id']} सहित {len(domains)} जुड़े डोमेन निलंबित करें।")
    if phones:
        ids = ", ".join(p["id"] for p in phones)
        actions_en.append(f"DoT / Telecom Operators: Block and trace VoIP numbers {ids}.")
        actions_hi.append(f"DoT / टेलीकॉम ऑपरेटर: VoIP नंबर {ids} ब्लॉक करें और उनका स्रोत खोजें।")
    if ssls:
        ids = ", ".join(s["id"] for s in ssls)
        actions_en.append(f"Certificate Authorities / CERT-In: Request revocation and issuance logs for {ids}.")
        actions_hi.append(f"प्रमाणपत्र प्राधिकरण / CERT-In: {ids} के रद्दीकरण और जारी करने के लॉग माँगें।")
    if results and len(results) > 1:
        actions_en.append("I4C / NCRP: Merge victim complaints citing these indicators on cybercrime.gov.in (helpline 1930).")
        actions_hi.append("I4C / NCRP: इन संकेतकों वाली पीड़ित शिकायतों को cybercrime.gov.in (हेल्पलाइन 1930) पर एक केस में जोड़ें।")

    pct = int(weakest * 100)
    summary_en = (
        f"Investigation starting from {seed} uncovered {len(results)} connected indicators across {max_hop} hop(s): "
        f"{len(domains)} domains, {len(upis)} UPI handles, {len(phones)} phone numbers and {len(ssls)} SSL certificates. "
        f"Every link was kept only if its evidence confidence stayed at or above {int(cutoff * 100)}% "
        f"(weakest retained path: {pct}%). {len(blocked)} weak clues (shared hosting, public CDN, commodity kits) "
        f"were excluded as probable decoys and are listed separately."
    )
    summary_hi = (
        f"{seed} से शुरू हुई जाँच में {max_hop} चरणों में {len(results)} जुड़े संकेतक मिले: "
        f"{len(domains)} डोमेन, {len(upis)} UPI हैंडल, {len(phones)} फ़ोन नंबर और {len(ssls)} SSL प्रमाणपत्र। "
        f"केवल वही लिंक रखे गए जिनका विश्वास-स्तर {int(cutoff * 100)}% या उससे अधिक रहा "
        f"(सबसे कमज़ोर रखा गया मार्ग: {pct}%)। {len(blocked)} कमज़ोर संकेत "
        f"(साझा होस्टिंग, सार्वजनिक CDN, आम किट) संभावित भ्रामक संकेत मानकर अलग रखे गए हैं।"
    )

    return {
        "case_id": case_id,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed_indicator": seed,
        "min_confidence": cutoff,
        "severity": _severity(len(domains), len(upis), len(results)),
        "window": {"first_seen": first_seen, "last_seen": last_seen},
        "summary": summary_en,
        "summary_hi": summary_hi,
        "recommended_actions": actions_en,
        "recommended_actions_hi": actions_hi,
        "timeline": timeline,
        "indicators_with_evidence": results,
        "excluded_decoys": blocked,
    }


# --- PDF -------------------------------------------------------------------
_PDF_REPLACE = {"—": "-", "–": "-", "×": "x", "’": "'", "“": '"', "”": '"', "…": "..."}


def _pdf_safe(text):
    text = str(text)
    for k, v in _PDF_REPLACE.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")


class _CasePDF(FPDF):
    def header(self):
        self.set_fill_color(10, 14, 23)
        self.rect(0, 0, 210, 20, "F")
        self.set_xy(10, 6)
        self.set_text_color(0, 245, 212)
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 8, "ScamGraph  |  Cyber Crime Intelligence Case File", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(30, 41, 59)
        self.set_y(26)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"Synthetic sandbox data - not real evidence   |   Page {self.page_no()}/{{nb}}", align="C")


def _h(pdf, text):
    pdf.set_x(pdf.l_margin)
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, _pdf_safe(text), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(0, 180, 160)
    pdf.line(10, pdf.get_y(), 60, pdf.get_y())
    pdf.ln(2)
    pdf.set_text_color(30, 41, 59)


def build_case_file_pdf(case_json, max_rows=40):
    pdf = _CasePDF()
    pdf.alias_nb_pages()
    pdf.set_margins(10, 26, 10)
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 9, _pdf_safe(case_json["case_id"]), new_x="LMARGIN", new_y="NEXT")

    sev = case_json["severity"]
    r, g, b = {"CRITICAL": (239, 68, 68), "HIGH": (249, 115, 22), "MEDIUM": (202, 138, 4), "LOW": (34, 197, 94)}[sev]
    pdf.set_fill_color(r, g, b)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(38, 7, f"SEVERITY: {sev}", fill=True, align="C")
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 7, _pdf_safe(f"   Seed: {case_json['seed_indicator']}   |   Cutoff: {int(case_json['min_confidence'] * 100)}%"),
             new_x="LMARGIN", new_y="NEXT")
    w = case_json["window"]
    pdf.set_font("Helvetica", "", 9)
    pdf.cell(0, 6, _pdf_safe(f"Activity window: {w['first_seen']}  to  {w['last_seen']}   |   Generated: {case_json['generated_at']}"),
             new_x="LMARGIN", new_y="NEXT")

    _h(pdf, "1. Executive summary")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, 5.5, _pdf_safe(case_json["summary"]), new_x="LMARGIN", new_y="NEXT")

    _h(pdf, "2. Recommended agency actions")
    pdf.set_font("Helvetica", "", 10)
    for i, act in enumerate(case_json["recommended_actions"], 1):
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5.5, _pdf_safe(f"{i}. {act}"), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    _h(pdf, "3. Earliest activity (first 10 events)")
    pdf.set_font("Helvetica", "", 8.5)
    for ev in case_json["timeline"][:10]:
        pdf.set_x(pdf.l_margin)
        pdf.cell(0, 5, _pdf_safe(f"[{ev['timestamp']}]  {ev['type'].upper():<8} {ev['indicator']}"),
                 new_x="LMARGIN", new_y="NEXT")

    items = case_json["indicators_with_evidence"]
    _h(pdf, f"4. Corroborated indicators (top {min(len(items), max_rows)} of {len(items)})")
    pdf.set_font("Helvetica", "", 7.5)
    pdf.set_x(pdf.l_margin)
    head = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=(15, 23, 42))
    pdf.set_fill_color(255, 255, 255)
    pdf.set_text_color(30, 41, 59)
    with pdf.table(col_widths=(46, 14, 9, 13, 30, 78), headings_style=head, line_height=4.2,
                   cell_fill_color=(241, 245, 249), cell_fill_mode="ROWS",
                   text_align=("LEFT", "LEFT", "CENTER", "CENTER", "LEFT", "LEFT")) as table:
        row = table.row()
        for h in ("Indicator", "Type", "Hop", "Conf.", "First seen", "Evidence"):
            row.cell(h)
        for it in items[:max_rows]:
            row = table.row()
            row.cell(_pdf_safe(it["id"]))
            row.cell(it["type"].upper())
            row.cell(str(it["hop"]))
            row.cell(f"{int(it['confidence'] * 100)}%")
            row.cell(_pdf_safe(it["first_seen"][:10]))
            row.cell(_pdf_safe(it["reason"]))

    ex = case_json.get("excluded_decoys", [])
    if ex:
        _h(pdf, f"5. Excluded as probable decoys ({len(ex)})")
        pdf.set_font("Helvetica", "", 8.5)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 4.8, _pdf_safe(
            "These indicators were reachable only through weak, commodity links (shared hosting, public CDN, "
            "common kits) and are NOT recommended for enforcement without further evidence: "
            + ", ".join(e["Indicator"] for e in ex[:12]) + (" ..." if len(ex) > 12 else "")),
            new_x="LMARGIN", new_y="NEXT")

    return bytes(pdf.output())


# --- CSV / STIX ---------------------------------------------------------------
def _csv_safe(value):
    s = str(value)
    if s[:1] in ("=", "@") or (s[:1] in ("+", "-") and not re.match(r"^[+-]\d", s)):
        return "'" + s
    return s


def build_ioc_csv(case_json):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["indicator", "type", "confidence_pct", "hop", "first_seen_utc", "evidence"])
    for it in case_json["indicators_with_evidence"]:
        w.writerow([_csv_safe(it["id"]), it["type"], int(it["confidence"] * 100), it["hop"],
                    it["first_seen"], _csv_safe(it["reason"])])
    return buf.getvalue()


_STIX_NS = uuid.UUID("5c0d1e7a-3b9e-4c55-9a52-1d6f6a2b7e10")
_STIX_PATTERNS = {
    "domain": "domain-name:value",
    "ip": "ipv4-addr:value",
    "ssl": "x509-certificate:serial_number",
    "upi": "x-upi-handle:value",
    "phone": "x-phone-number:value",
    "tracker": "x-analytics-id:value",
    "html_kit": "x-html-kit:value",
}


def _stix_ts(ts):
    return ts.replace("Z", ".000Z") if ts and "." not in ts else ts


def build_stix_bundle(case_json):
    """STIX 2.1 bundle: one Campaign, one Indicator per IOC, 'indicates' relationships."""
    now = _stix_ts(case_json["generated_at"])
    first, last = case_json["window"]["first_seen"], case_json["window"]["last_seen"]
    camp_id = f"campaign--{uuid.uuid5(_STIX_NS, case_json['case_id'])}"
    objects = [{
        "type": "campaign", "spec_version": "2.1", "id": camp_id, "created": now, "modified": now,
        "name": f"{case_json['case_id']} (seed {case_json['seed_indicator']})",
        "description": case_json["summary"],
        "first_seen": _stix_ts(first), "last_seen": _stix_ts(last),
    }]
    for it in case_json["indicators_with_evidence"]:
        prop = _STIX_PATTERNS.get(it["type"], "x-indicator:value")
        value = it["id"][4:] if it["type"] == "ssl" and it["id"].startswith("SSL:") else it["id"]
        value = value.replace("\\", "\\\\").replace("'", "\\'")
        ind_id = f"indicator--{uuid.uuid5(_STIX_NS, it['type'] + ':' + it['id'])}"
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind_id, "created": now, "modified": now,
            "name": f"{it['type']}: {it['id']}", "description": it["reason"],
            "indicator_types": ["malicious-activity"],
            "pattern": f"[{prop} = '{value}']", "pattern_type": "stix",
            "valid_from": _stix_ts(it["first_seen"]), "confidence": int(it["confidence"] * 100),
        })
        objects.append({
            "type": "relationship", "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(_STIX_NS, ind_id + camp_id)}",
            "created": now, "modified": now, "relationship_type": "indicates",
            "source_ref": ind_id, "target_ref": camp_id,
        })
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(_STIX_NS, 'bundle:' + case_json['case_id'])}",
            "objects": objects}


# ---------------------------------------------------------------------------
# Business Kundli
# ---------------------------------------------------------------------------
CIN_RE = re.compile(r"\b[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b", re.I)
GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", re.I)
_STOP_NAME_WORDS = {"pvt", "private", "ltd", "limited", "llp"}
_SCAM_CLAIM_WORDS = ["whatsapp", "telegram", "300%", "guaranteed", "assured returns",
                     "ipo allotment", "vip club", "block trade", "block-trade"]


def _name_tokens(name):
    return [t for t in re.sub(r"[^a-z0-9]+", " ", name.lower()).split() if t not in _STOP_NAME_WORDS]


def _match_businesses(clean_text, businesses, ids):
    q_tokens = _name_tokens(clean_text)
    q_domains = {d["value"] for d in extract_indicators(clean_text) if d["type"] == "domain"}
    cands = []
    for b in businesses:
        via_id = (
            (b.get("cin") and b["cin"] in ids["cin"])
            or (b.get("gstin") and b["gstin"] in ids["gstin"])
            or (b.get("official_domain") and b["official_domain"].lower() in q_domains)
        )
        tokens = _name_tokens(b["name"])
        hits = sum(1 for t in tokens if any(_ratio(t, q) >= 88 for q in q_tokens))
        coverage = hits / len(tokens) if tokens else 0
        if via_id:
            cands.append((b, 1.0, True))
        elif hits >= 2 and coverage >= 0.5:
            cands.append((b, coverage, False))
    full = [c for c in cands if c[1] >= 0.999]
    if full:
        cands = full
    cands.sort(key=lambda c: -c[1])
    return [c[0] for c in cands]


def _regulator_ok(reg):
    low = (reg or "").lower()
    if not low or any(bad in low for bad in ("not found", "not registered", "cancel")):
        return False
    return True


def check_business_kundli(query_text, businesses):
    clean, injections = sanitize_with_report(query_text)
    q_lower = clean.lower()
    ids = {"cin": {m.upper() for m in CIN_RE.findall(clean)},
           "gstin": {m.upper() for m in GSTIN_RE.findall(clean)}}
    q_domains = [d["value"] for d in extract_indicators(clean) if d["type"] == "domain"]
    matched = _match_businesses(clean, businesses, ids)

    base = {"clean_text": clean, "injection_findings": injections,
            "identifiers": {"cin": sorted(ids["cin"]), "gstin": sorted(ids["gstin"]), "domains": q_domains}}
    guard = []
    if injections:
        guard.append({"field": "Prompt-Injection Guard", "status": "warn",
                      "detail": f"{len(injections)} hidden or instruction-like payload(s) stripped before analysis. "
                                "Scoring uses registry data only; embedded text cannot change a verdict."})

    if not matched:
        return {**base, "verdict": "Unverified - Entity Not Found", "trust_score": 15, "risk": "high", "matches": [],
                "findings": guard + [
                    {"field": "MCA Corporate Registry", "status": "fail", "detail": "No matching corporate entity in offline registry."},
                    {"field": "GSTIN Record", "status": "fail", "detail": "No GST registration located."},
                    {"field": "SEBI / RBI Regulator", "status": "fail", "detail": "Regulatory claim cannot be verified."},
                    {"field": "Live Internet Lookup", "status": "skip", "detail": "Restricted to offline verified world."}]}

    primary = matched[0]
    score, findings = 0, list(guard)
    status_low = primary["status"].lower()
    closed = "closed" in status_low or "struck off" in status_low

    if primary.get("cin"):
        score += 10 if closed else 35
        findings.append({"field": "MCA Corporate Registry", "status": "fail" if closed else "pass",
                         "detail": f"CIN {primary['cin']} - Status: {primary['status']}"})
    else:
        findings.append({"field": "MCA Corporate Registry", "status": "fail", "detail": "Entity missing from corporate registry."})

    if primary.get("gstin"):
        score += 25
        findings.append({"field": "GSTIN Record", "status": "pass", "detail": f"GSTIN {primary['gstin']}"})
    else:
        findings.append({"field": "GSTIN Record", "status": "fail", "detail": "No valid GSTIN found."})

    reg = primary.get("regulator", "")
    reg_ok = _regulator_ok(reg)
    if reg_ok:
        score += 30
        findings.append({"field": "Regulator Check", "status": "pass", "detail": reg})
    else:
        findings.append({"field": "Regulator Check", "status": "fail", "detail": reg or "Not registered"})

    if "sebi" in q_lower and "sebi" not in reg.lower():
        findings.append({"field": "Claim Check", "status": "fail",
                         "detail": f"Message cites SEBI registration, but the record shows: {reg or 'none'}."})
    elif "sebi" in q_lower and "cancel" in reg.lower():
        findings.append({"field": "Claim Check", "status": "fail", "detail": f"SEBI claim contradicted: {reg}."})

    foreign = [d for d in q_domains if d != (primary.get("official_domain") or "").lower()]
    if foreign:
        findings.append({"field": "Domain Check", "status": "fail",
                         "detail": f"Message links to {', '.join(foreign)}; official domain is {primary.get('official_domain')}."})

    scam_claims = any(w in q_lower for w in _SCAM_CLAIM_WORDS)
    legit_record = (not closed) and primary.get("cin") and score >= 60
    if scam_claims:
        findings.append({"field": "Channel & Claim Check", "status": "warn",
                         "detail": f"Unofficial tip-channel or guaranteed-return language invoking {primary['name']}."})

    if closed:
        verdict, score, risk = "Defunct Entity - Registration Misuse Likely", min(score, 15), "high"
    elif legit_record and (scam_claims or foreign):
        verdict, score, risk = "Likely Impersonation", 20, "high"
        findings.append({"field": "Impersonation Signal", "status": "fail",
                         "detail": f"Real firm ({primary['name']}) cited alongside scam markers. Verify only via {primary.get('official_domain')}."})
    elif len(matched) > 1:
        verdict, score, risk = "Unverified (Same-Name Ambiguity)", min(score, 45), "medium"
        findings.append({"field": "Name Disambiguation", "status": "warn",
                         "detail": f"Matched {len(matched)} distinct entities: {', '.join(m['name'] for m in matched)}. Ask for the CIN."})
    elif not primary.get("cin") and not primary.get("gstin"):
        verdict, risk = "Unverified - Not in MCA/Regulator Registry", "high"
    elif score >= 75:
        verdict, risk = "Verified", "low"
    elif score >= 40:
        verdict, risk = "Partially Verified (No Valid Licence)", "medium"
    else:
        verdict, risk = "Unverified / High Risk", "high"

    if injections:
        risk = "high"
        if verdict == "Verified":
            verdict = "Verified Record, Hostile Message"
    findings.append({"field": "Live External APIs", "status": "skip", "detail": "Offline deterministic verification only."})
    return {**base, "verdict": verdict, "trust_score": max(0, min(score, 100)), "risk": risk,
            "matches": matched, "findings": findings}