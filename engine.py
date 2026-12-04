import json
from collections import deque, defaultdict
import networkx as nx
from sklearn.feature_extraction.text import TfidfVectorizer

WEIGHTS = {
    "SHARED_UPI_HANDLE": 0.95,
    "SHARED_SSL_SERIAL": 0.90,
    "SHARED_TRACKING_ID": 0.85,
    "SHARED_PHONE": 0.85,
    "SHARED_HTML_KIT": 0.30,      # Decoy trap: commodity phishing template
    "SHARED_HOSTING_IP": 0.20,    # Decoy trap: shared cheap hosting
    "SHARED_NAMESERVER": 0.10     # Decoy trap: public CDN
}

class ScamGraphEngine:
    def __init__(self, world_path="data/world_data.json"):
        with open(world_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        self.nodes = {n["id"]: n for n in raw["nodes"]}
        self.businesses = raw.get("businesses", [])
        self.G = nx.Graph()
        for n in raw["nodes"]:
            self.G.add_node(n["id"], **n)
        for e in raw["edges"]:
            w = WEIGHTS.get(e["relation"], 0.1)
            if self.G.has_edge(e["source"], e["target"]):
                old_w = self.G[e["source"]][e["target"]]["weight"]
                new_w = round(1 - (1 - old_w) * (1 - w), 3)
                self.G[e["source"]][e["target"]]["weight"] = new_w
                self.G[e["source"]][e["target"]]["reasons"].append((e["relation"], e["evidence"], w))
            else:
                self.G.add_edge(
                    e["source"], e["target"],
                    weight=w,
                    reasons=[(e["relation"], e["evidence"], w)]
                )

    def pivot(self, seed_id, min_confidence=0.65):
        seed_id = seed_id.strip()
        if seed_id not in self.G:
            exact = [nid for nid in self.G.nodes if nid.lower() == seed_id.lower()]
            if exact:
                seed_id = exact[0]
            else:
                partial = [nid for nid in self.G.nodes if seed_id.lower() in nid.lower()]
                if partial:
                    seed_id = sorted(partial)[0]
                else:
                    return {
                        "error": f"Seed '{seed_id}' not found in synthetic world.",
                        "results": [],
                        "edges": [],
                        "blocked_decoys": []
                    }

        visited = {seed_id: {"confidence": 1.0, "reason": "Initial investigation seed", "hop": 0}}
        queue = deque([seed_id])
        sub_edges = []
        blocked_decoys = []

        while queue:
            curr = queue.popleft()
            curr_conf = visited[curr]["confidence"]
            for nbr in self.G.neighbors(curr):
                edge_data = self.G[curr][nbr]
                w = edge_data["weight"]
                top_reason = max(edge_data["reasons"], key=lambda x: x[2])

                if w < min_confidence:
                    blocked_decoys.append({
                        "Indicator": nbr,
                        "Type": self.nodes[nbr]["type"].upper(),
                        "Weak Clue": top_reason[0],
                        "Confidence": f"{int(w*100)}%",
                        "Why Rejected": f"Below threshold ({int(w*100)}% < {int(min_confidence*100)}%): {top_reason[1]}"
                    })
                    continue

                path_conf = round(curr_conf * w, 3)
                if path_conf < min_confidence:
                    continue

                sub_edges.append({
                    "source": curr,
                    "target": nbr,
                    "relation": top_reason[0],
                    "evidence": top_reason[1],
                    "confidence": w
                })
                if nbr not in visited:
                    visited[nbr] = {
                        "confidence": path_conf,
                        "reason": f"{top_reason[0]}: {top_reason[1]}",
                        "hop": visited[curr]["hop"] + 1
                    }
                    queue.append(nbr)

        results = []
        for nid, info in visited.items():
            node_obj = self.nodes[nid]
            results.append({
                "id": nid,
                "type": node_obj["type"],
                "first_seen": node_obj["first_seen"],
                "confidence": info["confidence"],
                "reason": info["reason"],
                "hop": info["hop"],
                "meta": node_obj.get("meta", {})
            })
        results.sort(key=lambda x: (x["hop"], -x["confidence"]))

        seen_blocked = {}
        for b in blocked_decoys:
            if b["Indicator"] not in visited and b["Indicator"] not in seen_blocked:
                seen_blocked[b["Indicator"]] = b

        return {
            "seed": seed_id,
            "results": results,
            "edges": sub_edges,
            "blocked_decoys": list(seen_blocked.values())
        }

    def unmask_campaigns(self, min_confidence=0.65):
        strong_G = nx.Graph()
        for n, attr in self.G.nodes(data=True):
            strong_G.add_node(n, **attr)
        for u, v, attr in self.G.edges(data=True):
            if attr["weight"] >= min_confidence:
                strong_G.add_edge(u, v, **attr)

        raw_clusters = []
        predicted_labels = {}
        camp_idx = 1

        for comp in nx.connected_components(strong_G):
            if len(comp) < 3:
                continue
            cid = f"DETECTED_CLUSTER_{camp_idx}"
            camp_idx += 1
            domains = [n for n in comp if self.nodes[n]["type"] == "domain"]
            upis = [n for n in comp if self.nodes[n]["type"] == "upi"]
            ssls = [n for n in comp if self.nodes[n]["type"] == "ssl"]
            phones = [n for n in comp if self.nodes[n]["type"] == "phone"]

            corpus_docs = [
                f"{self.nodes[d]['meta'].get('title', '')} {self.nodes[d]['meta'].get('sms_lure', '')}"
                for d in domains
            ]
            combined_text = " ".join(corpus_docs) if corpus_docs else "infrastructure cluster"
            sample_title = self.nodes[domains[0]]["meta"].get("title", "Unknown Operation") if domains else "Infrastructure Cluster"

            for n in comp:
                predicted_labels[n] = cid

            raw_clusters.append({
                "cluster_id": cid,
                "inferred_profile": sample_title,
                "corpus_text": combined_text,
                "total_indicators": len(comp),
                "domains_count": len(domains),
                "upis": upis,
                "ssls": ssls,
                "phones": phones,
                "sample_domains": sorted(domains)[:5]
            })

        # TF-IDF ML Keyword Extraction across discovered clusters
        if raw_clusters:
            vec = TfidfVectorizer(stop_words="english", max_features=40)
            tfidf_matrix = vec.fit_transform([c["corpus_text"] for c in raw_clusters])
            feature_names = vec.get_feature_names_out()
            for idx, c in enumerate(raw_clusters):
                row = tfidf_matrix[idx].toarray().flatten()
                top_indices = row.argsort()[-5:][::-1]
                keywords = [feature_names[i] for i in top_indices if row[i] > 0]
                c["tfidf_keywords"] = ", ".join(keywords) if keywords else "N/A"
                del c["corpus_text"]

        return raw_clusters, predicted_labels

    def evaluate_bcubed(self, predicted_labels, answer_key_path="data/answer_key.json"):
        with open(answer_key_path, "r", encoding="utf-8") as f:
            truth = json.load(f)

        items = [i for i in truth if i in predicted_labels]
        if not items:
            return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "recovered_items": 0, "total_truth": len(truth)}

        truth_clusters = defaultdict(set)
        pred_clusters = defaultdict(set)
        for i in truth:
            truth_clusters[truth[i]].add(i)
        for i, c in predicted_labels.items():
            pred_clusters[c].add(i)

        precisions, recalls = [], []
        for i in truth:
            t_set = truth_clusters[truth[i]]
            if i not in predicted_labels:
                recalls.append(0.0)
                continue
            p_set = pred_clusters[predicted_labels[i]]
            overlap = len(t_set & p_set)
            precisions.append(overlap / len(p_set))
            recalls.append(overlap / len(t_set))

        avg_p = sum(precisions) / len(precisions) if precisions else 0.0
        avg_r = sum(recalls) / len(recalls) if recalls else 0.0
        f1 = (2 * avg_p * avg_r / (avg_p + avg_r)) if (avg_p + avg_r) > 0 else 0.0
        return {
            "precision": round(avg_p, 4),
            "recall": round(avg_r, 4),
            "f1": round(f1, 4),
            "recovered_items": len(items),
            "total_truth": len(truth)
        }