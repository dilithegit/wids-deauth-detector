"""inspect_data.py - Phase 2: look at the raw dataset before using it."""
import sys
from pathlib import Path

import pandas as pd

# Use the path given on the command line, or the default file.
path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/Aassociation-Disassociation_Dataset.csv")
if not path.exists():
    sys.exit(f"File not found: {path}")

df = pd.read_csv(path)

print("=== Shape (rows, columns) ===")
print(df.shape)

print("\n=== Columns and data types ===")
print(df.dtypes)

print("\n=== First 5 rows ===")
print(df.head())

print("\n=== Missing values per column ===")
print(df.isna().sum())

# Columns with few distinct values are usually labels or categories.
print("\n=== Columns with 30 or fewer distinct values ===")
for col in df.columns:
    n = df[col].nunique(dropna=False)
    if n <= 30:
        print(f"\n{col} ({n} distinct values)")
        print(df[col].value_counts(dropna=False))

# --- Checks specific to this dataset (column names confirmed from the file header) ---
if {"@timestamp", "dataType"}.issubset(df.columns):
    # Turn the text timestamps into real date-times so we can sort and compare them.
    df["time"] = pd.to_datetime(
        df["@timestamp"], format="%b %d, %Y @ %H:%M:%S.%f", errors="coerce"
    )
    print("\n=== Timestamps that failed to parse (should be 0) ===")
    print(df["time"].isna().sum())

    print("\n=== Time range and row count per label ===")
    print(df.groupby("dataType")["time"].agg(["min", "max", "count"]))

    print("\n=== Events per device, split by label ===")
    print(pd.crosstab(df["mac_address"], df["dataType"]))

    print("\n=== association value, split by label ===")
    print(pd.crosstab(df["association"], df["dataType"]))