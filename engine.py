import json
import os
from collections import Counter, defaultdict, deque

import networkx as nx
from sklearn.feature_extraction.text import TfidfVectorizer

# Evidence strength per relation. Strong = operator-controlled identifiers,
# weak = commodity infrastructure that many unrelated sites share (decoys).
WEIGHTS = {
    "SHARED_UPI_HANDLE": 0.95,
    "SHARED_SSL_SERIAL": 0.90,
    "SHARED_TRACKING_ID": 0.85,
    "SHARED_PHONE": 0.85,
    "SHARED_HTML_KIT": 0.30,      # decoy: commodity phishing template
    "SHARED_HOSTING_IP": 0.20,    # decoy: cheap shared hosting
    "SHARED_NAMESERVER": 0.10,    # decoy: public CDN / DNS
}

# Hosting IPs are only linked by weak edges, so they would never join a cluster.
# A weak-only node of these types is attached to a campaign when most of its
# already-clustered neighbours belong to that one campaign. Commodity kits and
# public nameservers are deliberately never attached.
ATTACHABLE_TYPES = {"ip"}
ATTACH_MIN_NEIGHBOURS = 3
ATTACH_MIN_SHARE = 0.60

NAIVE_CUTOFF = 0.10  # "every shared artefact counts" baseline used by the Decoy Lab


class ScamGraphEngine:
    def __init__(self, world_path="data/world_data.json", answer_key_path="data/answer_key.json"):
        with open(world_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        self.answer_key_path = answer_key_path
        self.nodes = {n["id"]: n for n in raw["nodes"]}
        self.businesses = raw.get("businesses", [])
        self.G = nx.Graph()
        for n in raw["nodes"]:
            self.G.add_node(n["id"], **n)
        for e in raw["edges"]:
            w = WEIGHTS.get(e["relation"], 0.1)
            if self.G.has_edge(e["source"], e["target"]):
                old_w = self.G[e["source"]][e["target"]]["weight"]
                # noisy-OR: independent pieces of evidence reinforce each other
                self.G[e["source"]][e["target"]]["weight"] = round(1 - (1 - old_w) * (1 - w), 3)
                self.G[e["source"]][e["target"]]["reasons"].append((e["relation"], e["evidence"], w))
            else:
                self.G.add_edge(e["source"], e["target"], weight=w,
                                reasons=[(e["relation"], e["evidence"], w)])
        self._truth = None
        self._memo = {}
        self._layout = None

    # ------------------------------------------------------------------ lookup
    def resolve(self, seed_id, allow_partial=True):
        """Map user input to a node id (exact, case-insensitive, then optional partial)."""
        seed_id = (seed_id or "").strip()
        if not seed_id:
            return None
        if seed_id in self.G:
            return seed_id
        low = seed_id.lower()
        for nid in self.G.nodes:
            if nid.lower() == low:
                return nid
        if allow_partial:
            partial = sorted(nid for nid in self.G.nodes if low in nid.lower())
            if partial:
                return partial[0]
        return None

    def suggest(self, text, limit=5):
        low = (text or "").lower().strip()
        if not low:
            return []
        return sorted(nid for nid in self.G.nodes if low[:8] in nid.lower())[:limit]

    # ------------------------------------------------------------------- pivot
    def pivot(self, seed_id, min_confidence=0.65):
        resolved = self.resolve(seed_id)
        if resolved is None:
            hints = self.suggest(seed_id)
            hint_txt = f" Did you mean: {', '.join(hints)}?" if hints else ""
            return {"error": f"Seed '{(seed_id or '').strip()}' not found in the synthetic world.{hint_txt}",
                    "results": [], "edges": [], "blocked_decoys": []}
        seed_id = resolved

        visited = {seed_id: {"confidence": 1.0, "reason": "Initial investigation seed", "hop": 0}}
        queue = deque([seed_id])
        sub_edges, seen_edges, blocked = [], set(), []

        while queue:
            curr = queue.popleft()
            curr_conf = visited[curr]["confidence"]
            for nbr in self.G.neighbors(curr):
                edge_data = self.G[curr][nbr]
                w = edge_data["weight"]
                top = max(edge_data["reasons"], key=lambda x: x[2])

                if w < min_confidence:
                    blocked.append({
                        "Indicator": nbr,
                        "Type": self.nodes[nbr]["type"].upper(),
                        "Weak Clue": top[0],
                        "Confidence": f"{int(w * 100)}%",
                        "Why Rejected": f"Below threshold ({int(w * 100)}% < {int(min_confidence * 100)}%): {top[1]}",
                    })
                    continue

                path_conf = round(curr_conf * w, 3)
                if path_conf < min_confidence:
                    continue

                key = frozenset((curr, nbr))
                if key not in seen_edges:
                    seen_edges.add(key)
                    sub_edges.append({"source": curr, "target": nbr, "relation": top[0],
                                      "evidence": top[1], "confidence": w})
                if nbr not in visited:
                    visited[nbr] = {"confidence": path_conf,
                                    "reason": f"{top[0]}: {top[1]}",
                                    "hop": visited[curr]["hop"] + 1}
                    queue.append(nbr)

        results = []
        for nid, info in visited.items():
            node = self.nodes[nid]
            results.append({"id": nid, "type": node["type"], "first_seen": node["first_seen"],
                            "confidence": info["confidence"], "reason": info["reason"],
                            "hop": info["hop"], "meta": node.get("meta", {})})
        results.sort(key=lambda x: (x["hop"], -x["confidence"]))

        seen_blocked = {}
        for b in blocked:
            if b["Indicator"] not in visited and b["Indicator"] not in seen_blocked:
                seen_blocked[b["Indicator"]] = b

        return {"seed": seed_id, "min_confidence": min_confidence, "results": results,
                "edges": sub_edges, "blocked_decoys": list(seen_blocked.values())}

    # --------------------------------------------------------------- clustering
    def _components(self, min_confidence):
        """Strong-edge connected components + weak infrastructure attachment (memoised)."""
        key = ("comp", round(float(min_confidence), 3))
        if key in self._memo:
            return self._memo[key]

        strong = nx.Graph()
        strong.add_nodes_from(self.G.nodes)
        strong.add_edges_from((u, v) for u, v, a in self.G.edges(data=True)
                              if a["weight"] >= min_confidence)
        comps = [set(c) for c in nx.connected_components(strong) if len(c) >= 3]
        comps.sort(key=lambda c: (-len(c), min(c)))

        membership = {n: i for i, comp in enumerate(comps) for n in comp}
        for n in self.G.nodes:
            if n in membership or self.nodes[n]["type"] not in ATTACHABLE_TYPES:
                continue
            votes = Counter(membership[nb] for nb in self.G.neighbors(n) if nb in membership)
            total = sum(votes.values())
            if total >= ATTACH_MIN_NEIGHBOURS:
                idx, cnt = votes.most_common(1)[0]
                if cnt / total >= ATTACH_MIN_SHARE:
                    membership[n] = idx
                    comps[idx].add(n)

        labels = {n: f"DETECTED_CLUSTER_{i + 1}" for n, i in membership.items()}
        self._memo[key] = (comps, labels)
        return comps, labels

    def unmask_campaigns(self, min_confidence=0.65):
        key = ("camp", round(float(min_confidence), 3))
        if key in self._memo:
            return self._memo[key]

        comps, labels = self._components(min_confidence)
        clusters = []
        for i, comp in enumerate(comps):
            by_type = defaultdict(list)
            for n in comp:
                by_type[self.nodes[n]["type"]].append(n)
            domains = sorted(by_type["domain"])
            titles = Counter(self.nodes[d]["meta"].get("title", "") for d in domains)
            lures = Counter(self.nodes[d]["meta"].get("sms_lure", "") for d in domains)
            profile = titles.most_common(1)[0][0] if titles else "Infrastructure Cluster"
            lure = lures.most_common(1)[0][0] if lures else ""
            corpus = " ".join(f"{self.nodes[d]['meta'].get('title', '')} "
                              f"{self.nodes[d]['meta'].get('sms_lure', '')}" for d in domains)
            clusters.append({
                "cluster_id": f"DETECTED_CLUSTER_{i + 1}",
                "inferred_profile": profile or "Unknown Operation",
                "observed_lure": lure,
                "corpus_text": corpus or "infrastructure cluster",
                "total_indicators": len(comp),
                "domains_count": len(domains),
                "upis": sorted(by_type["upi"]),
                "ssls": sorted(by_type["ssl"]),
                "phones": sorted(by_type["phone"]),
                "trackers": sorted(by_type["tracker"]),
                "ips": sorted(by_type["ip"]),
                "sample_domains": domains[:5],
                "types_count": {t: len(v) for t, v in by_type.items()},
                "members": sorted(comp),
            })

        if clusters:
            try:
                vec = TfidfVectorizer(stop_words="english", max_features=40, sublinear_tf=True)
                matrix = vec.fit_transform([c["corpus_text"] for c in clusters])
                names = vec.get_feature_names_out()
                for idx, c in enumerate(clusters):
                    row = matrix[idx].toarray().flatten()
                    top = row.argsort()[-5:][::-1]
                    kws = [names[j] for j in top if row[j] > 0]
                    c["tfidf_keywords"] = ", ".join(kws) if kws else "N/A"
            except ValueError:  # empty vocabulary
                for c in clusters:
                    c["tfidf_keywords"] = "N/A"
        for c in clusters:
            c.pop("corpus_text", None)

        self._memo[key] = (clusters, labels)
        return clusters, labels

    def cluster_for(self, node_id, min_confidence=0.65):
        clusters, labels = self.unmask_campaigns(min_confidence)
        cid = labels.get(node_id)
        return next((c for c in clusters if c["cluster_id"] == cid), None)

    # --------------------------------------------------------------- evaluation
    def truth(self):
        if self._truth is None:
            if os.path.exists(self.answer_key_path):
                with open(self.answer_key_path, "r", encoding="utf-8") as f:
                    self._truth = json.load(f)
            else:
                self._truth = {}
        return self._truth

    def evaluate_bcubed(self, predicted_labels, answer_key_path=None):
        """B-Cubed precision/recall/F1 over every ground-truth indicator."""
        if answer_key_path and answer_key_path != self.answer_key_path:
            with open(answer_key_path, "r", encoding="utf-8") as f:
                truth = json.load(f)
        else:
            truth = self.truth()
        if not truth:
            return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "recovered_items": 0, "total_truth": 0}

        truth_clusters = defaultdict(set)
        for i, c in truth.items():
            truth_clusters[c].add(i)
        pred_clusters = defaultdict(set)
        for i, c in predicted_labels.items():
            pred_clusters[c].add(i)

        ps, rs = [], []
        for i, camp in truth.items():
            t_set = truth_clusters[camp]
            if i in predicted_labels:
                p_set = pred_clusters[predicted_labels[i]]
                overlap = len(t_set & p_set)
                ps.append(overlap / len(p_set))
                rs.append(overlap / len(t_set))
            else:
                ps.append(1.0)
                rs.append(1 / len(t_set))

        p, r = sum(ps) / len(ps), sum(rs) / len(rs)
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4),
                "recovered_items": sum(1 for i in truth if i in predicted_labels),
                "total_truth": len(truth)}

    def evaluate_sweep(self, cutoffs=None):
        cutoffs = cutoffs or [round(0.10 + 0.05 * i, 2) for i in range(18)]
        rows = []
        for c in cutoffs:
            comps, labels = self._components(c)
            s = self.evaluate_bcubed(labels)
            rows.append({"cutoff": c, "clusters": len(comps), "precision": s["precision"],
                         "recall": s["recall"], "f1": s["f1"]})
        return rows

    def cluster_composition(self, predicted_labels):
        """Per predicted cluster: how many real campaigns were mixed, how many decoys pulled in."""
        truth = self.truth()
        groups = defaultdict(list)
        for n, c in predicted_labels.items():
            groups[c].append(n)
        rows = []
        for cid, members in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            camps = Counter(truth[m] for m in members if m in truth)
            decoys = [m for m in members if m not in truth]
            rows.append({
                "Cluster": cid,
                "Size": len(members),
                "Real campaigns inside": len(camps),
                "Decoy nodes pulled in": len(decoys),
                "Breakdown": ", ".join(f"{k.replace('CAMP_', '').replace('_', ' ').title()} x{v}" for k, v in camps.most_common()),
            })
        return rows

    # ------------------------------------------------------------- visual helpers
    def layout(self):
        """Fixed 2-D layout of the whole world (weak links pull gently, strong links pull hard)."""
        if self._layout is None:
            H = nx.Graph()
            H.add_nodes_from(self.G.nodes)
            for u, v, a in self.G.edges(data=True):
                H.add_edge(u, v, weight=a["weight"] ** 3)
            self._layout = nx.spring_layout(H, weight="weight", seed=11, k=0.35, iterations=120)
        return self._layout