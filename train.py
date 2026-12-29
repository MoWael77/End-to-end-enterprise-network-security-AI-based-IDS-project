"""Isolation Forest trained on NORMAL sessions only; tested on whole unseen sessions."""
import sys, joblib, pandas as pd, sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from common import matrix, baseline, FEATURES

SEED = 42
df = pd.read_csv("processed_syslog.csv", parse_dates=["collected_at"])
start = df.groupby("session")["collected_at"].min().sort_values()
normal = [s for s in start.index if set(df.loc[df.session == s, "label"]) <= {"normal", "uncertain"}]
if len(normal) < 2:
    sys.exit("Need at least 2 sessions labelled normal (1 to train, 1 to test).")
train_sessions = normal[:-1]                      # the newest normal session is held out
train = df[df.session.isin(train_sessions) & (df.label == "normal")]
test = df[~df.session.isin(train_sessions) & df.label.isin(["normal", "suspicious"])].copy()

type_freq = train["message_type"].value_counts(normalize=True).to_dict()
model = make_pipeline(StandardScaler(),
                      IsolationForest(n_estimators=200, random_state=SEED))
Xtr = matrix(train, type_freq)
model.fit(Xtr)
threshold = float(pd.Series(-model.score_samples(Xtr)).quantile(0.95))
joblib.dump({"model": model, "type_freq": type_freq, "threshold": threshold}, "ids_model.joblib")

test["score"] = -model.score_samples(matrix(test, type_freq))
test["model"] = (test.score > threshold).astype(int)
test["baseline"] = baseline(test)
y = (test.label == "suspicious").astype(int)
report = (f"sklearn {sklearn.__version__}, pandas {pd.__version__}, seed {SEED}\n"
          f"features: {FEATURES}\ntrain sessions: {train_sessions} ({len(train)} rows)\n"
          f"test sessions: {sorted(test.session.unique())} ({len(test)} rows)\n"
          f"threshold (95th percentile of training scores): {threshold:.4f}\n")
for name in ["model", "baseline"]:
    report += (f"\n=== {name} ===\n"
               + classification_report(y, test[name], labels=[0, 1],
                                       target_names=["normal", "suspicious"], zero_division=0)
               + f"Confusion matrix [[TN FP][FN TP]]:\n{confusion_matrix(y, test[name], labels=[0, 1])}\n")
open("evaluation.txt", "w").write(report)
test.to_csv("test_predictions.csv", index=False)
print(report)
