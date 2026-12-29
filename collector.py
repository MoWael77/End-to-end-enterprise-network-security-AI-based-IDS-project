"""Watches syslog_export.json and appends only NEW records to raw_syslog.csv."""
import csv, hashlib, json, os, time
from collections import Counter
from datetime import datetime

EXPORT, RAW, SESSION = "syslog_export.json", "raw_syslog.csv", "session.txt"
FIELDS = ["record_key", "collected_at", "event_time", "source_ip", "severity",
          "message", "original_record", "session", "label", "latency_s"]

def seen_keys():
    if not os.path.exists(RAW):
        return set()
    with open(RAW, newline="", encoding="utf-8") as f:
        return {r["record_key"] for r in csv.DictReader(f)}

def current_session():
    try:
        name, label = open(SESSION, encoding="utf-8-sig").read().strip().split(",")
        return name.strip(), label.strip().lower()
    except (OSError, ValueError):
        return "unassigned", "unknown"

def collect(seen):
    modified = os.path.getmtime(EXPORT)
    with open(EXPORT, encoding="utf-8-sig") as f:
        entries = json.load(f)["entries"]
    count, rows = Counter(), []
    session, label = current_session()
    for e in entries:
        original = json.dumps(e, sort_keys=True)
        digest = hashlib.sha256(original.encode()).hexdigest()[:20]
        count[digest] += 1                      # identical repeated events get #2, #3...
        key = f"{digest}#{count[digest]}"
        if key in seen:
            continue
        rows.append({"record_key": key,
                     "collected_at": datetime.now().isoformat(timespec="milliseconds"),
                     "event_time": e.get("time") or "NA",
                     "source_ip": e.get("source") or "NA",
                     "severity": e.get("priority") or "NA",
                     "message": e.get("message") or "NA",
                     "original_record": original, "session": session, "label": label,
                     "latency_s": round(time.time() - modified, 2)})
    if rows:
        new_file = not os.path.exists(RAW)
        with open(RAW, "a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, FIELDS)
            if new_file:
                w.writeheader()
            w.writerows(rows)
        seen.update(r["record_key"] for r in rows)
    return len(rows)

if __name__ == "__main__":
    seen = seen_keys()
    print(f"Collector running. {len(seen)} records already saved. Ctrl+C to stop.")
    while True:
        try:
            n = collect(seen)
            if n:
                print(f"saved {n} new record(s)")
        except FileNotFoundError:
            print("Waiting for syslog_export.json - is the Packet Tracer script started?")
        except (json.JSONDecodeError, KeyError):
            print("Export file incomplete, retrying")
        except OSError as err:
            print("File error (close the CSV in Excel):", err)
        time.sleep(2)
