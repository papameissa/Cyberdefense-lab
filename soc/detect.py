#!/usr/bin/env python3
"""Chasse aux menaces : interroge Elasticsearch et genere un rapport d'incident.

Correle les alertes reseau (Suricata) et applicatives (portail) par adresse IP.
Usage : python3 soc/detect.py --minutes 120
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path


class Elastic:
    def __init__(self, url, password):
        self.url = url.rstrip("/")
        token = base64.b64encode(f"elastic:{password}".encode()).decode()
        self.headers = {"Content-Type": "application/json", "Authorization": f"Basic {token}"}

    def search(self, body):
        req = urllib.request.Request(
            f"{self.url}/filebeat-*/_search", data=json.dumps(body).encode(),
            headers=self.headers, method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - URL fixee par l'operateur
            return json.load(resp)


def time_filter(minutes):
    return {"range": {"@timestamp": {"gte": f"now-{minutes}m"}}}


def count_by_ip(es, minutes, action):
    body = {
        "size": 0,
        "query": {"bool": {"filter": [time_filter(minutes), {"term": {"event.action": action}}]}},
        "aggs": {"ip": {"terms": {"field": "source.ip", "size": 20}}},
    }
    return {b["key"]: b["doc_count"] for b in es.search(body)["aggregations"]["ip"]["buckets"]}


def suricata_alerts(es, minutes):
    body = {
        "size": 0,
        "query": {"bool": {"filter": [time_filter(minutes), {"term": {"suricata.event_type": "alert"}}]}},
        "aggs": {
            "signature": {
                "terms": {"field": "suricata.alert.signature", "size": 20},
                "aggs": {"ip": {"terms": {"field": "source.ip", "size": 5}}},
            },
            "ip": {"terms": {"field": "source.ip", "size": 20}},
        },
    }
    aggs = es.search(body)["aggregations"]
    signatures = [
        (b["key"], b["doc_count"], [i["key"] for i in b["ip"]["buckets"]])
        for b in aggs["signature"]["buckets"]
    ]
    by_ip = {b["key"]: b["doc_count"] for b in aggs["ip"]["buckets"]}
    return signatures, by_ip


def severity(ip, failures, blocked, ids, successes):
    if ip in successes and failures.get(ip, 0) >= 5:
        return "CRITIQUE", "connexion reussie apres une serie d'echecs : compte peut-etre compromis"
    if ip in ids and (ip in failures or ip in blocked):
        return "ELEVEE", "attaque confirmee par le reseau (Suricata) ET l'application"
    if ip in blocked or failures.get(ip, 0) >= 5:
        return "MOYENNE", "force brute sur le portail"
    if ip in ids:
        return "MOYENNE", "activite malveillante detectee par Suricata"
    return "FAIBLE", "echecs de connexion isoles"


def build_report(minutes, failures, blocked, successes, signatures, ids_by_ip):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    suspects = set(failures) | set(blocked) | set(ids_by_ip)
    order = {"CRITIQUE": 0, "ELEVEE": 1, "MOYENNE": 2, "FAIBLE": 3}
    rows = sorted(
        ((ip, *severity(ip, failures, blocked, ids_by_ip, successes)) for ip in suspects),
        key=lambda r: (order[r[1]], r[0]),
    )
    lines = [
        f"# Rapport d'incident SOC - {now}",
        "",
        f"Periode analysee : {minutes} dernieres minutes.",
        "",
        "## Adresses suspectes",
        "",
        "| Adresse IP | Severite | Echecs | Blocages | Alertes IDS | Analyse |",
        "|---|---|---|---|---|---|",
    ]
    for ip, level, reason in rows:
        lines.append(f"| {ip} | **{level}** | {failures.get(ip, 0)} | {blocked.get(ip, 0)} "
                     f"| {ids_by_ip.get(ip, 0)} | {reason} |")
    if not rows:
        lines.append("| - | - | - | - | - | Aucune activite suspecte |")
    lines += ["", "## Alertes Suricata", "", "| Signature | Nombre | Sources |", "|---|---|---|"]
    for sig, count, ips in signatures:
        lines.append(f"| {sig} | {count} | {', '.join(ips)} |")
    if not signatures:
        lines.append("| - | 0 | - |")
    lines += [
        "",
        "## Recommandations",
        "",
        "- Bloquer durablement les adresses de severite ELEVEE ou CRITIQUE sur le pare-feu.",
        "- En cas de severite CRITIQUE : changer le mot de passe du compte et verifier ses actions.",
        "- Verifier que les tentatives d'injection n'ont produit aucune erreur 500 cote application.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--url", default=os.environ.get("ES_URL", "http://localhost:9200"))
    parser.add_argument("--out", default="docs/rapports")
    args = parser.parse_args()

    password = os.environ.get("ELASTIC_PASSWORD")
    if not password:
        print("ELASTIC_PASSWORD absent : lance `make rapport`.")
        return 2

    es = Elastic(args.url, password)
    try:
        failures = count_by_ip(es, args.minutes, "login_failure")
        blocked = count_by_ip(es, args.minutes, "login_blocked")
        successes = count_by_ip(es, args.minutes, "login_success")
        signatures, ids_by_ip = suricata_alerts(es, args.minutes)
    except urllib.error.URLError as err:
        print(f"Elasticsearch injoignable ({err}). ELK est-il demarre (make elk-up) ?")
        return 1

    report = build_report(args.minutes, failures, blocked, successes, signatures, ids_by_ip)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"rapport-soc-{datetime.now():%Y%m%d-%H%M}.md"
    path.write_text(report, encoding="utf-8")
    print(report)
    print(f"Rapport enregistre : {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
