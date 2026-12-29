"""Live detection: scores new rows of raw_syslog.csv, writes alerts once."""
import csv, os, time
from datetime import datetime
import joblib, pandas as pd
from common import extract, matrix, baseline

ALERTS, RESULTS = "ids_alerts.csv", "ids_results.csv"
FIELDS = ["record_key", "detection_time", "event_time", "source_ip", "message",
          "score", "threshold", "model_flag", "rule_flag", "alert_level"]

def keys(path):
    if not os.path.exists(path):
        return set()
    with open(path, newline="", encoding="utf-8") as f:
        return {r["record_key"] for r in csv.DictReader(f)}

def append(path, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, FIELDS)
        if new:
            w.writeheader()
        w.writerow(row)

def detect(bundle, done, alerted):
    raw = pd.read_csv("raw_syslog.csv", keep_default_na=False).replace("NA", None)
    if set(raw.record_key) <= done:
        return
    df = extract(raw)
    df["score"] = -bundle["model"].score_samples(matrix(df, bundle["type_freq"]))
    df["rule"] = baseline(df)
    for r in df[~df.record_key.isin(done)].itertuples():
        flag = int(r.score > bundle["threshold"])
        level = "HIGH" if flag and r.rule else "MEDIUM" if r.rule else "LOW" if flag else "none"
        row = dict(zip(FIELDS, [r.record_key, datetime.now().isoformat(timespec="seconds"),
                   r.event_time, r.source_ip, r.message, round(r.score, 4),
                   round(bundle["threshold"], 4), flag, int(r.rule), level]))
        if level != "none" and r.record_key not in alerted:
            append(ALERTS, row)
            alerted.add(r.record_key)
            print(f"[{level}] {r.source_ip} score={r.score:.3f} {r.message}")
        append(RESULTS, row)
        done.add(r.record_key)

if __name__ == "__main__":
    bundle = joblib.load("ids_model.joblib")
    done, alerted = keys(RESULTS), keys(ALERTS)
    print("IDS running. Ctrl+C to stop.")
    while True:
        try:
            if os.path.exists("raw_syslog.csv"):
                detect(bundle, done, alerted)
        except (OSError, pd.errors.ParserError, ValueError) as err:
            print("Temporary problem, retrying:", err)
        time.sleep(2)
