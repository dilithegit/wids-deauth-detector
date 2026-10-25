"""test_detector.py - Phase 7: repeatable checks for the detector (REPLAY MODE)."""
import subprocess
import sys
import tempfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    """Run detect.py with the given arguments and return (exit code, all printed text)."""
    result = subprocess.run([sys.executable, "src/detect.py", *args],
                            cwd=ROOT, capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


results = []

# 1. Attack slice: expect alerts.
code, out = run("--start", "2022-10-24 12:30", "--end", "2022-10-24 14:00")
results.append(("Attack period raises alerts", code == 0 and "[ALERT]" in out))

# 2. Normal-only slice: expect no alerts (false-alarm test).
code, out = run("--start", "2022-10-28")
results.append(("Normal period raises no alerts", code == 0 and "[ALERT]" not in out))

# 3. Missing input file.
code, out = run("--input", "data/does_not_exist.csv")
results.append(("Missing file gives clear error", code != 0 and "not found" in out))

with tempfile.TemporaryDirectory() as tmp:
    # 4. File with the wrong columns.
    bad_cols = Path(tmp) / "wrong_columns.csv"
    pd.DataFrame({"a": [1, 2], "b": [3, 4]}).to_csv(bad_cols, index=False)
    code, out = run("--input", str(bad_cols))
    results.append(("Wrong columns give clear error", code != 0 and "missing required columns" in out))

    # 5. Missing values in 3 of 20 attack rows.
    test = pd.read_csv(ROOT / "data" / "test.csv")
    sample = test[test["label"] == 1].head(20).copy()
    sample.loc[sample.index[:3], "event_count"] = None
    bad_vals = Path(tmp) / "missing_values.csv"
    sample.to_csv(bad_vals, index=False)
    code, out = run("--input", str(bad_vals))
    results.append(("Missing values dropped with warning", code == 0 and "dropped 3" in out))

# 6. Time range with no data.
code, out = run("--start", "2030-01-01")
results.append(("Empty time range gives clear error", code != 0 and "No windows" in out))

print("=== Detector checks (replay mode) ===")
for name, passed in results:
    print(f"[{'PASS' if passed else 'FAIL'}] {name}")
passed_count = sum(p for _, p in results)
print(f"\n{passed_count} of {len(results)} checks passed")
sys.exit(0 if passed_count == len(results) else 1)