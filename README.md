\# Machine-Learning-Based Wireless Intrusion Detection System (WIDS)



A prototype that classifies per-device 10-second windows of Wi-Fi association events as normal or attack

(deauthentication/disassociation flood) using a scikit-learn Decision Tree, then raises alerts and writes an event log.



\*\*This is a replay of recorded data. It is not live wireless capture, and it does not interfere with any network.\*\*



\## Dataset

Wi-Fi Association\_Disassociation Dataset (Gebresilassie et al., Electronics 2023, doi:10.3390/electronics12173731),

from https://github.com/samsonkg/Wi-Fi-Association\_Disassociation-Dataset.

\- Access-point log events: timestamp, device (anonymised device1-device16), associated/disassociated, label normal/attack.

\- Deauthentication and disassociation attacks share one "attack" label, so the model cannot tell them apart.

\- The copy used here has 376,429 events (244,017 attack, 132,412 normal); the repository README states 609,560.



\## Setup (Windows PowerShell)

&#x20;   cd wids-project

&#x20;   py -m venv .venv

&#x20;   .\\.venv\\Scripts\\Activate.ps1

&#x20;   pip install -r requirements.txt

&#x20;   Invoke-WebRequest -Uri "https://raw.githubusercontent.com/samsonkg/Wi-Fi-Association\_Disassociation-Dataset/main/Aassociation-Disassociation\_Dataset.csv" -OutFile "data\\Aassociation-Disassociation\_Dataset.csv"



\## Run order

&#x20;   python src\\inspect\_data.py     # look at the raw data

&#x20;   python src\\build\_features.py   # events -> per-device 10 s windows (data\\windows.csv)

&#x20;   python src\\train\_model.py      # chronological split + Decision Tree (results\\decision\_tree.joblib)

&#x20;   python src\\evaluate.py         # metrics, confusion matrix (results\\)

&#x20;   python src\\detect.py --start "2022-10-24 12:30" --end "2022-10-24 14:00"   # replay + alerts (logs\\alerts.csv)

&#x20;   python src\\test\_detector.py    # automated checks (6 of 6 passed on my machine)



\## How it works

1\. Events are sorted by time and grouped by device into 10-second windows (137,625 windows).

2\. Features per window: event\_count, events\_per\_second, disassoc\_count, assoc\_count, disassoc\_ratio, burst\_span\_s.

&#x20;  The device name is never a feature (some devices appear in only one class).

3\. Each class is split chronologically: earliest 70% trains (96,336 windows), latest 30% tests (41,289 windows).

4\. DecisionTreeClassifier(max\_depth=4, class\_weight="balanced", random\_state=42).

5\. The detector scores each window with the saved model. A device is alerted at most once per 60 recorded seconds.



\## Results (held-out test set, attack = positive class)

| Accuracy | Precision | Recall | F1 |

|---|---|---|---|

| 0.9967 | 1.0000 | 0.9128 | 0.9544 |



Confusion matrix: TN 39,717 / FP 0 / FN 137 / TP 1,435 (see results\\confusion\_matrix.png).

An always-normal classifier scores 0.9619 accuracy on the same test set. All 137 missed attack windows contain a single event;

recall on attack windows with 2 or more events is 1.0000 (diagnostic only).



\## Limitations

\- Recorded access-point logs, not raw 802.11 frames: no frame subtype and no signal strength.

\- Normal traffic in this lab data is scheduled (one event per window), which makes the task easier than real traffic;

&#x20; the zero false alarms should not be read as real-world performance.

\- A window with a single event cannot be told apart from normal, so recall is capped below 100%.

\- The device shown in an alert is not a verified attacker; MAC addresses can be spoofed.

\- One testbed and one dataset. A long attack session may straddle the train/test boundary.

\- Live monitor-mode capture was not attempted: a check with Npcap's WlanHelper on the development laptop returned an error,

&#x20; so monitor-mode support could not be confirmed.



\## Safety

Only public recorded data is used. No attack traffic is generated and no network is touched.



\## AI assistance

Built with Claude (Anthropic) as a tutor and coding assistant for planning, dataset research, and drafting the scripts.

