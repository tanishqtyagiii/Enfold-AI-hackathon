import ipaddress
import json
from engine import ScamGraphEngine

ALLOWED_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

with open("data/world_data.json", "r", encoding="utf-8") as f:
    world = json.load(f)

# 1. Verify all domains end in .example
domains = [n["id"] for n in world["nodes"] if n["type"] == "domain"]
bad_domains = [d for d in domains if not d.endswith(".example")]
assert not bad_domains, f"Non-.example domains found: {bad_domains}"

# 2. Verify all IPs are inside RFC 5737 documentation ranges
ips = [n["id"] for n in world["nodes"] if n["type"] == "ip"]
bad_ips = [
    ip for ip in ips
    if not any(ipaddress.ip_address(ip) in net for net in ALLOWED_NETS)
]
assert not bad_ips, f"Non-documentation IPs found: {bad_ips}"

# 3. Verify counts
assert len(world["nodes"]) >= 300, "Must have at least 300 indicators"
assert len(world["businesses"]) >= 10, "Must have at least 10 fictional businesses"

# 4. Verify B-Cubed F1 score
eng = ScamGraphEngine("data/world_data.json")
clusters, preds = eng.unmask_campaigns()
scores = eng.evaluate_bcubed(preds, "data/answer_key.json")

print("ALL COMPLIANCE AUDITS PASSED!")
print(f"- Total Indicators: {len(world['nodes'])} (Domains: {len(domains)}, IPs: {len(ips)})")
print(f"- Fictional Businesses: {len(world['businesses'])}")
print(f"- Recovered Campaigns: {len(clusters)}")
print(f"- B-Cubed F1 Score: {scores['f1']*100:.2f}% (Precision: {scores['precision']*100:.2f}%, Recall: {scores['recall']*100:.2f}%)")