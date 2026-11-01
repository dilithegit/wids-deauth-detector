# Detecting Wi-Fi deauthentication floods with machine learning

Mobile and Wireless Security assignment, Strathmore University.
Okwudili Ujubuonu, admission no. 192072, CNS-A.

A deauthentication flood sends fake "leave the network" messages to keep devices off Wi-Fi.
This project is a small wireless intrusion detection system (WIDS) that looks at recorded Wi-Fi
traffic and flags the windows that look like a flood. It uses a Decision Tree from scikit-learn.

**It replays recorded data. It does not capture live traffic.**

## What I found

I tested the same idea on two public datasets.

| | First dataset (access-point logs) | AWID3 Deauth (802.11 frames) |
|---|---|---|
| Window | 10 seconds per device | 1 second per access point |
| Windows | 137,625 (5,237 attack) | 1,186 (180 attack) |
| Test windows | 41,289 (1,572 attack) | 356 (69 attack) |
| Decision Tree recall | 0.913 | 1.000 |
| Decision Tree precision | 1.000 | 1.000 |
| Confusion matrix (TN / FP / FN / TP) | 39,717 / 0 / 137 / 1,435 | 287 / 0 / 0 / 69 |

- On the first dataset the model did real work. The 137 misses are all windows with a single event,
  which looks the same as normal traffic.
- On AWID3 a one-line rule ("any real deauthentication frame in the window means attack") scores
  the same as the Decision Tree and the Random Forest. In that capture the normal traffic has almost
  no real deauthentication frames (3 out of 576,472 frames), so the test is easy. It cannot show how
  a detector copes with legitimate deauthentications, such as a phone roaming.
- Early on I made a mistake: I counted subtype 12 frames of every type as deauthentications. Control
  frames (type 1, subtype 12) are CTS and are ordinary traffic. Checking `wlan.fc.type` fixed it, and
  the scripts here use the corrected definition.

## How it works

1. Group the traffic into short windows (10 s per device, or 1 s per access point).
2. Compute simple features per window: counts, rates, shares, and the number of different destinations.
3. Train a Decision Tree (`max_depth=4`, `class_weight="balanced"`) on the earliest 70% of windows.
4. Test on the latest 30%. The split is by time, not random, and device or MAC addresses are never used as features.
5. Report precision, recall, F1, accuracy and the confusion matrix. Raise an alert when a window is flagged,
   with a 60-second cooldown per device so one flood gives one alert.

## Folder layout

```
src/
  inspect_data.py          first dataset: look at the raw file
  build_features.py        first dataset: 10-second windows
  train_model.py           first dataset: train the Decision Tree
  evaluate.py              first dataset: metrics and confusion matrix
  detect.py                first dataset: replay detector, writes logs/alerts.csv
  test_detector.py         six automated checks for detect.py
  build_awid_features.py   AWID3: 1-second windows from the Deauth CSVs
  train_awid.py            AWID3: train and test (all features)
  train_awid_noreason.py   AWID3: same without the reason-code features
  make_noreason.py         makes train_awid_noreason.py from train_awid.py
  export_awid_ui.py        AWID3: packages the results for the web page
ui/index.html              replay page (open it in a browser after export_awid_ui.py)
results/                   saved models, metrics and confusion matrices
logs/alerts.csv            alert log from detect.py
```

The `data/` folder is not in the repository (the files are large).

## Running it

Windows, PowerShell, from the project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**First dataset.** Download the CSV from the dataset's repository
(https://github.com/samsonkg/Wi-Fi-Association_Disassociation-Dataset) into `data/`, then:

```powershell
py src\inspect_data.py
py src\build_features.py
py src\train_model.py
py src\evaluate.py
py src\detect.py          # options are described at the top of the file
py src\test_detector.py   # should print: 6 of 6 checks passed
```

**AWID3.** Get the Deauth files from Kaggle (`suumia/awid3-dataset`, folder `CSV/1.Deauth`). The files
that contain attacks are `Deauth_21.csv` to `Deauth_32.csv`. Set `FOLDER` at the top of
`src\build_awid_features.py` to where they are saved, then:

```powershell
pip install kagglehub
py src\build_awid_features.py
py src\train_awid.py
py src\make_noreason.py
py src\train_awid_noreason.py
py src\export_awid_ui.py
```

Then double-click `ui\index.html` and press Play. The page replays the 356 test windows and shows
flags, alerts and the tree's reasoning. It checks its own counts against the export script.

## Limits

- One lab and one attack tool in each dataset, so I cannot say how it behaves on other networks.
- AWID3's normal traffic has almost no real deauthentications, so zero false alarms there is not strong evidence.
- The first dataset's attack label covers deauthentication and disassociation together.
- Live capture on Windows needs an adapter and driver that expose raw 802.11 frames. I could not confirm that
  for my laptop, so I did not attempt it.

## AI use

I used Claude (Anthropic) as a tutor and coding assistant to plan the project, find datasets and write
first versions of the scripts, the poster and the web page. I ran every script on my own machine,
checked the outputs, and can explain the code.

## References

- Gebresilassie et al., "Wi-Fi Association_Disassociation Dataset", Electronics 12(17):3731, 2023.
- Chatzoglou et al., AWID3, IEEE Access 9, 2021.
- Kolias et al., "Intrusion Detection in 802.11 Networks: Empirical Evaluation of Threats and a Public Dataset" (AWID), IEEE Communications Surveys & Tutorials, 2016.
