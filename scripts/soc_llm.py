"""
Pull high-severity Wazuh alerts from the indexer and write short incident-report
drafts with a LOCAL LLM (Ollama). No log data leaves the machine.

Run via an SSH tunnel so the laptop can reach the indexer (which listens on
localhost inside WAZUH01):
    ssh -L 9200:127.0.0.1:9200 cemal@192.168.10.30
Set the password in an env var (so it never lands in git):
    $env:WAZUH_PASS="your_password"   # PowerShell
    python soc_llm.py
"""
import requests, datetime, urllib3, os
from collections import defaultdict
urllib3.disable_warnings()

WAZUH_IP     = "127.0.0.1"            # via the SSH tunnel
INDEXER_PORT = 9200
INDEXER_USER = "admin"
INDEXER_PASS = os.environ.get("WAZUH_PASS", "YOUR_WAZUH_PASSWORD")
OLLAMA_URL   = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.2:3b"
OUT_FILE     = "soc_report.md"

# 1. Pull only the three attack alerts (keeps CVE noise out)
query = {
    "size": 100,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {"bool": {"must": [
        {"terms": {"rule.id": ["60204", "100100", "60159"]}},
        {"range": {"timestamp": {"gte": "now-24h"}}},
    ]}},
}
url = f"https://{WAZUH_IP}:{INDEXER_PORT}/wazuh-alerts-*/_search"
hits = requests.post(url, auth=(INDEXER_USER, INDEXER_PASS),
                     json=query, verify=False).json()["hits"]["hits"]
print(f"{len(hits)} alerts found.")

# 2. Keep only the useful fields
def slim(a):
    s = a["_source"]; r = s.get("rule", {})
    ed = s.get("data", {}).get("win", {}).get("eventdata", {})
    mitre = r.get("mitre", {}).get("id", [])
    return {
        "rule":    r.get("description", "?"),
        "level":   r.get("level", "?"),
        "mitre":   ",".join(mitre) if isinstance(mitre, list) else mitre,
        "account": ed.get("targetUserName") or ed.get("memberName") or "-",
        "source":  ed.get("ipAddress", "-"),
        "service": ed.get("serviceName", "-"),
    }

groups = defaultdict(list)
for h in hits:
    s = slim(h)
    groups[s["rule"]].append(s)

# 3. Ask the local LLM only for the prose (facts come straight from the alert)
def summarise(rule, events):
    accounts = sorted({e["account"] for e in events if e["account"] != "-"})
    data = (f"Rule: {rule}\nEvent count: {len(events)}\n"
            f"Severity: {events[0]['level']}\nMITRE: {events[0]['mitre']}\n"
            f"Accounts: {', '.join(accounts) or 'N/A'}\n"
            f"Source IP: {events[0]['source']}\nService: {events[0]['service']}\n")
    prompt = (
        "You are a SOC analyst. Write a short incident report in ENGLISH for the "
        "Wazuh alert below. Use EXACTLY this format:\n\n"
        "Summary: <one sentence, what happened>\n"
        "Assessment: <one sentence, how serious and why>\n"
        "Recommendation: <one sentence, what to do>\n\n"
        "Use ONLY the given data. Do not invent IPs, accounts or numbers. "
        "Each line under 25 words. Respond in English only.\n\n"
        f"Alert data:\n{data}"
    )
    r = requests.post(OLLAMA_URL, json={"model": OLLAMA_MODEL, "prompt": prompt,
                                        "stream": False, "options": {"temperature": 0.2}})
    return r.json().get("response", "(no response)")

# 4. Write the report. Severity / MITRE / counts are written by the script,
#    NOT by the LLM, so the hard facts are always correct.
with open(OUT_FILE, "w", encoding="utf-8") as f:
    f.write("# SOC Incident Reports (LLM-assisted)\n")
    f.write(f"Generated: {datetime.datetime.now():%Y-%m-%d %H:%M}\n\n")
    for rule, events in groups.items():
        print(f"Summarising: {rule} ...")
        text = summarise(rule, events)
        f.write(f"## {rule}\n")
        f.write(f"**Severity:** {events[0]['level']} | "
                f"**MITRE:** {events[0]['mitre']} | **Events:** {len(events)}\n\n")
        f.write(text.strip() + "\n\n---\n\n")

print(f"Done -> {OUT_FILE}")
