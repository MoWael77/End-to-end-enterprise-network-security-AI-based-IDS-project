"""raw_syslog.csv (never changed) -> processed_syslog.csv + dataset_summary.txt"""
import pandas as pd
from common import extract

raw = pd.read_csv("raw_syslog.csv", keep_default_na=False)
dupes = int(raw["record_key"].duplicated().sum())
df = raw.drop_duplicates("record_key").replace("NA", None)
missing = df[["event_time", "source_ip", "severity", "message"]].isna().sum()
no_message = int(df["message"].isna().sum())
df = df.dropna(subset=["message"])
# Packet Tracer time formats vary, so invalid = empty or without hh:mm:ss
bad_time = ~df["event_time"].fillna("").astype(str).str.contains(r"\d{1,2}:\d{2}:\d{2}")
df = extract(df.assign(event_time_invalid=bad_time.astype(int)))
df.loc[(df.label == "normal") & (df.is_security == 1), "label"] = "uncertain"
df.to_csv("processed_syslog.csv", index=False)
summary = (f"Raw records: {len(raw)}\nDuplicate keys removed: {dupes}\n"
           f"Rows without message removed: {no_message}\nProcessed records: {len(df)}\n"
           f"Invalid event timestamps (kept, flagged): {int(bad_time.sum())}\n\n"
           f"Missing values:\n{missing.to_string()}\n\n"
           f"Labels:\n{df['label'].value_counts().to_string()}\n\n"
           f"Records per session:\n{df.groupby(['session', 'label']).size().to_string()}\n")
open("dataset_summary.txt", "w").write(summary)
print(summary)
