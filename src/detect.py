"""detect.py - Phase 6: replay RECORDED windows through the trained model and raise alerts.

REPLAY MODE: this reads recorded data from a file. It is NOT live wireless capture.
"""
import argparse
import time
from pathlib import Path

import joblib
import pandas as pd

MODEL = Path("results/decision_tree.joblib")
LOG = Path("logs/alerts.csv")
WINDOW_S = 10      # must match WINDOW_SECONDS in build_features.py
COOLDOWN_S = 60    # a device must be quiet this long (recorded time) before a NEW alert

parser = argparse.ArgumentParser(description="Replay recorded windows through the WIDS model.")
parser.add_argument("--input", default="data/test.csv", help="CSV of windows to replay")
parser.add_argument("--start", help='only replay windows from this time, e.g. "2022-10-24 12:30"')
parser.add_argument("--end", help="only replay windows up to this time")
parser.add_argument("--delay", type=float, default=0.0, help="seconds to pause per window (for demos)")
args = parser.parse_args()

bundle = joblib.load(MODEL)
model, FEATURES = bundle["model"], bundle["features"]

if not Path(args.input).exists():
    raise SystemExit(f"Input file not found: {args.input}")
df = pd.read_csv(args.input)

# Validate the input FIRST: the same columns the model was trained on must be present.
required = FEATURES + ["mac_address", "window_start"]
missing = [c for c in required if c not in df.columns]
if missing:
    raise SystemExit(f"Input is missing required columns: {missing}")

# Only now convert the timestamps; anything unreadable becomes empty and is dropped below.
df["window_start"] = pd.to_datetime(df["window_start"], errors="coerce")

before = len(df)
df = df.dropna(subset=required)
if len(df) < before:
    print(f"WARNING: dropped {before - len(df)} malformed rows with missing values")

if args.start:
    df = df[df["window_start"] >= pd.Timestamp(args.start)]
if args.end:
    df = df[df["window_start"] <= pd.Timestamp(args.end)]
df = df.sort_values("window_start").reset_index(drop=True)
if df.empty:
    raise SystemExit("No windows to replay in that time range.")

# The model scores every window (each window is independent, so batch = one-by-one).
df["predicted"] = model.predict(df[FEATURES])

print("=== REPLAY MODE: recorded data, not live capture ===")
print(f"Replaying {len(df)} windows from {df['window_start'].min()} to {df['window_start'].max()}\n")

last_flag = {}   # device -> recorded time of its most recent flagged window
log_rows = []
alerts = 0
for r in df.itertuples():
    if r.predicted == 1:
        previous = last_flag.get(r.mac_address)
        new_incident = previous is None or (r.window_start - previous).total_seconds() > COOLDOWN_S
        last_flag[r.mac_address] = r.window_start
        reason = (f"{r.event_count} events in {WINDOW_S}s ({r.events_per_second:.1f}/s), "
                  f"{r.disassoc_count} disassociations; classifier predicts attack")
        log_rows.append({
            "window_start": r.window_start, "device": r.mac_address,
            "event_count": r.event_count, "disassoc_count": r.disassoc_count,
            "events_per_second": r.events_per_second, "predicted": "attack",
            "reason": reason, "alert_raised": new_incident,
        })
        if new_incident:
            alerts += 1
            print(f"[ALERT] {r.window_start}  {r.mac_address}: possible deauth/disassociation flood - {reason}")
    if args.delay:
        time.sleep(args.delay)

LOG.parent.mkdir(exist_ok=True)
log = pd.DataFrame(log_rows, columns=["window_start", "device", "event_count", "disassoc_count",
                                      "events_per_second", "predicted", "reason", "alert_raised"])
log.to_csv(LOG, index=False)

flagged = int((df["predicted"] == 1).sum())
print("\n=== Summary ===")
print(f"Windows replayed: {len(df)} | flagged as attack: {flagged}")
print(f"Alerts raised (new incidents): {alerts} | repeats suppressed: {flagged - alerts}")
print(f"Event log written to {LOG}")

# Replay-mode check only: compare with the recorded labels (the detector never saw them).
if "label" in df.columns:
    tp = int(((df["label"] == 1) & (df["predicted"] == 1)).sum())
    fp = int(((df["label"] == 0) & (df["predicted"] == 1)).sum())
    print(f"Replay check vs recorded labels: attack windows {int((df['label'] == 1).sum())}, "
          f"caught {tp}, false alarms {fp}")