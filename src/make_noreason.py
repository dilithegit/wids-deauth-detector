from pathlib import Path

src = Path(__file__).resolve().parent / "train_awid.py"
text = src.read_text(encoding="utf-8")
for old, new in [('"unique_reason", "reason_count", ', ""),
                 ('"reason_share", ', ""),
                 ('"awid_', '"awid_noreason_')]:
    assert old in text, f"not found: {old}"
    text = text.replace(old, new)
(src.parent / "train_awid_noreason.py").write_text(text, encoding="utf-8")
print("Wrote src/train_awid_noreason.py")