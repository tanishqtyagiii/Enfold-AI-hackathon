# 🛡️ ScamGraph by Enfold AI — Cyber-Crime Infrastructure Investigator

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://enfold-ai-hackathon-8jfxyjmeddhc5oa5inlrpm.streamlit.app/)

> **🚀 Live Deployed App:** [https://enfold-ai-hackathon-8jfxyjmeddhc5oa5inlrpm.streamlit.app/](https://enfold-ai-hackathon-8jfxyjmeddhc5oa5inlrpm.streamlit.app/)

Start from a single scam SMS, WhatsApp forward, or payment handle and unravel the entire criminal syndicate behind it. ScamGraph traces high-confidence operator fingerprints (UPI handles, SSL certificates, VoIP phone numbers, and analytics trackers), filters out commodity infrastructure noise (shared hosting IPs, public CDNs, off-the-shelf phishing kits), and generates a bilingual, police-ready enforcement pack.

Everything runs inside an **air-gapped synthetic OSINT sandbox**: all domains use reserved `.example` TLDs, all IPs sit within RFC 5737 documentation blocks, and zero outbound network calls are ever made.

---

## Key Capabilities

* **🚨 SMS & Message Triage (`app.py`, `extractor.py`):** Extracts UPI handles, phone numbers, domains, and URLs from suspicious messages, resolves them against the threat graph, and flags unseen indicators as watchlist candidates.
* **🔍 Interactive Pivot Explorer (`engine.py`):** Traverses multi-hop infrastructure graphs with confidence-weighted edges, blocking low-trust decoy links while surfacing strong forensic attribution paths.
* **🗺️ Unsupervised Campaign Recovery:** Recovers all 4 distinct fraud syndicates (e-Challan, Bank KYC, Parcel Customs, and SEBI Stock-Tip scams) without ground-truth labels and extracts TF-IDF campaign profiles.
* **⚖️ Decoy Lab & Ablation Benchmark (`audit.py`):** Proves why evidence weighting matters by comparing a naive linking baseline against ScamGraph's confidence-cutoff clustering.
* **📁 Bilingual Case File & STIX 2.1 Export (`reporter.py`):** Generates court- and agency-ready evidence reports in **English** and **हिंदी** alongside downloadable **PDF**, **JSON**, **CSV**, and **STIX 2.1** threat-intelligence bundles.
* **🏢 Business Kundli & Prompt-Injection Defense:** Cross-checks claimed company names, CINs, GSTINs, and SEBI claims against corporate registry records while stripping hidden prompt-injection payloads before scoring.

---

## Validation & Ablation Results (`audit.py`)

Evaluated across **328 synthetic indicators** (290 domains, 8 IPs) and **10 business entities** against an isolated ground-truth key (`answer_key.json` is strictly separated from `engine.py`):

| Method | Confidence Cutoff | Clusters Recovered | B-Cubed Precision | B-Cubed Recall | B-Cubed F1 | Decoys / Innocent Sites Pulled In |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Naive Linking Baseline** | 10% | 3 (2 gangs merged) | 66.90% | 100.00% | **80.17%** | 30 innocent bakeries + shared kit |
| **ScamGraph (Enfold AI)** | **65%** | **4 (exact match)** | **100.00%** | **100.00%** | **100.00%** | **0 (all decoys rejected)** |

---

## Project Architecture

```text
├── app.py              # Streamlit multi-tab investigator workspace (Cyber Dark & Daylight Light themes)
├── engine.py           # NetworkX threat graph, confidence-weighted BFS pivot & B-Cubed clustering
├── extractor.py        # Regex & pattern IOC extractor (UPI, phone, domain, URL)
├── reporter.py         # Bilingual PDF/JSON/CSV/STIX 2.1 generator & Business Kundli verifier
├── generate_world.py   # Air-gapped synthetic OSINT world & ground-truth generator
├── audit.py            # Automated compliance, firewall & B-Cubed accuracy verification suite
└── requirements.txt    # Pinned Python dependencies