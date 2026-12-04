import json
import tempfile
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network

from engine import ScamGraphEngine
from reporter import build_case_file_json, build_case_file_pdf, check_business_kundli

st.set_page_config(page_title="ScamGraph Investigator", layout="wide")
st.title("ScamGraph: Cyber Crime Infrastructure Investigator")
st.caption("Offline OSINT Graph Pivot Engine, Campaign Unmasker, Police Case File Exporter & Business Kundli")

@st.cache_resource
def load_engine():
    return ScamGraphEngine("data/world_data.json")

engine = load_engine()

tab1, tab2, tab3, tab4 = st.tabs([
    "A. Pivot Engine",
    "B. Unmask Campaigns (B-Cubed F1)",
    "C. Police Case File (PDF & JSON)",
    "D. Business Kundli"
])

# --- PART A: PIVOT ENGINE ---
with tab1:
    st.subheader("Single-Seed Infrastructure Pivot")
    col1, col2 = st.columns([3, 1])
    with col1:
        sample_seeds = [
            "parivahan-pay-01.example",
            "echallan.desk@okaxis.example",
            "sbi-kyc-verify-01.example",
            "indiapost-track-01.example",
            "sebi-alpha-desk-01.example",
            "noida-bakery-shop-01.example"
        ]
        selected_preset = st.selectbox("Quick-pick a sample seed (or type your own below):", ["Custom..."] + sample_seeds)
        default_val = "" if selected_preset == "Custom..." else selected_preset
        seed_input = st.text_input("Enter Seed (Domain, UPI ID, Phone, SSL, or IP):", value=default_val)
    with col2:
        min_conf = st.slider("Min Confidence Threshold", 0.10, 0.95, 0.65, 0.05)

    if seed_input:
        pivot_res = engine.pivot(seed_input, min_confidence=min_conf)
        if "error" in pivot_res:
            st.error(pivot_res["error"])
        else:
            st.session_state["last_pivot"] = pivot_res
            results = pivot_res["results"]
            st.success(f"Connected {len(results)} indicators from seed `{pivot_res['seed']}` (Decoys filtered out).")

            # Interactive PyVis Graph
            net = Network(height="450px", width="100%", bgcolor="#0e1117", font_color="white")
            color_map = {
                "domain": "#ff4b4b",
                "upi": "#00cc96",
                "ssl": "#636efa",
                "tracker": "#ab63fa",
                "phone": "#ffa15a",
                "ip": "#8c8c8c",
                "html_kit": "#b6e880",
                "nameserver": "#8c8c8c"
            }
            for r in results:
                size = 28 if r["id"] == pivot_res["seed"] else 18
                net.add_node(
                    r["id"],
                    label=r["id"],
                    title=f"Type: {r['type']} | Conf: {int(r['confidence']*100)}% | {r['reason']}",
                    color=color_map.get(r["type"], "#19d3f3"),
                    size=size
                )
            for e in pivot_res["edges"]:
                if e["source"] in {r["id"] for r in results} and e["target"] in {r["id"] for r in results}:
                    net.add_edge(e["source"], e["target"], title=f"{e['relation']} ({int(e['confidence']*100)}%)")

            with tempfile.NamedTemporaryFile(delete=False, suffix=".html") as tmp:
                net.save_graph(tmp.name)
                with open(tmp.name, "r", encoding="utf-8") as f:
                    components.html(f.read(), height=470)

            df = pd.DataFrame([{
                "Indicator": r["id"],
                "Type": r["type"].upper(),
                "Hop": r["hop"],
                "Confidence": f"{int(r['confidence']*100)}%",
                "Link Reason & Evidence": r["reason"],
                "First Seen": r["first_seen"]
            } for r in results])
            st.dataframe(df, use_container_width=True)

# --- PART B: UNMASK CAMPAIGNS ---
with tab2:
    st.subheader("Autonomous Campaign Clustering & Answer-Key Evaluation")
    if st.button("Run Campaign Unmasker & Score B-Cubed F1", type="primary"):
        campaigns, pred_labels = engine.unmask_campaigns(min_confidence=0.65)
        scores = engine.evaluate_bcubed(pred_labels, "data/answer_key.json")

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Recovered Campaigns", len(campaigns))
        m2.metric("B-Cubed Precision", f"{scores['precision']*100:.1f}%")
        m3.metric("B-Cubed Recall", f"{scores['recall']*100:.1f}%")
        m4.metric("B-Cubed F1 Score", f"{scores['f1']*100:.1f}%")

        for c in campaigns:
            with st.expander(f"{c['cluster_id']}: {c['inferred_profile']} ({c['total_indicators']} indicators)", expanded=True):
                st.write(f"**UPI Handles:** {', '.join(c['upis']) or 'None'}")
                st.write(f"**SSL Serials:** {', '.join(c['ssls']) or 'None'}")
                st.write(f"**VoIP Phones:** {', '.join(c['phones']) or 'None'}")
                st.write(f"**Sample Domains ({c['domains_count']} total):** {', '.join(c['sample_domains'])}")

# --- PART C: POLICE CASE FILE ---
with tab3:
    st.subheader("One-Click Police Evidence Pack (PDF & JSON)")
    active_pivot = st.session_state.get("last_pivot") or engine.pivot("parivahan-pay-01.example", min_confidence=0.65)
    case_json = build_case_file_json(active_pivot)
    case_pdf = build_case_file_pdf(case_json)

    st.info(f"**Active Case Seed:** `{case_json['seed_indicator']}` — {case_json['summary']}")
    st.markdown("**Recommended Agency Actions:**")
    for act in case_json["recommended_actions"]:
        st.write(f"- {act}")

    c1, c2 = st.columns(2)
    with c1:
        st.download_button(
            label="Download Police Case File (PDF)",
            data=case_pdf,
            file_name=f"{case_json['case_id']}.pdf",
            mime="application/pdf",
            type="primary"
        )
    with c2:
        st.download_button(
            label="Download Machine-Readable Evidence (JSON)",
            data=json.dumps(case_json, indent=2),
            file_name=f"{case_json['case_id']}.json",
            mime="application/json"
        )

# --- PART D: BUSINESS KUNDLI ---
with tab4:
    st.subheader("Business Kundli: Entity & Claim Verification")
    sample_msg = (
        "Join Apex Capital Advisory Pvt Ltd WhatsApp VIP club! "
        "SEBI-registered institutional block trading desk with 300% guaranteed IPO allotment."
    )
    msg_input = st.text_area("Paste a business name, suspicious message, or webpage snippet:", value=sample_msg, height=110)

    if st.button("Verify Entity & Claims", type="primary"):
        report = check_business_kundli(msg_input, engine.businesses)
        col_a, col_b = st.columns(2)
        col_a.metric("Trust Score", f"{report['trust_score']} / 100")
        col_b.metric("Assessment", report["verdict"])

        st.table(pd.DataFrame(report["findings"]))