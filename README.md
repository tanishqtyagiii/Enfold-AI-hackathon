# Enfold-AI-hackathon
# ScamGraph: cyber-crime infrastructure investigator

Start from one scam SMS and unravel the whole network behind it. ScamGraph follows shared
payment handles, certificates, phone numbers and trackers, ignores the commodity infrastructure
that tricks naive tools (shared hosting, public CDNs, off-the-shelf phishing kits), and produces
a police-ready case file.

Everything runs offline on a synthetic world: domains end in `.example`, IPs sit in the RFC 5737
documentation ranges, and no live internet call is ever made.

## Run it

```bash
pip install -r requirements.txt
python generate_world.py     # builds data/world_data.json and data/answer_key.json
python audit.py              # compliance + quality checks (should print ALL ... PASSED)
streamlit run app.py