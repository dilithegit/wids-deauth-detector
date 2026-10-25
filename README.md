\# WIDS: Machine-Learning Wireless Intrusion Detection



A small system that reads Wi-Fi connection logs and raises an alert when a device is being kicked off the network by a \*\*deauthentication or disassociation flood\*\*.



!\[Python](https://img.shields.io/badge/Python-3.14-blue)

!\[scikit-learn](https://img.shields.io/badge/scikit--learn-Decision%20Tree-orange)

!\[Mode](https://img.shields.io/badge/mode-recorded%20data%20replay-red)



> \*\*Replay of recorded data, not live capture.\*\* The system reads a public dataset from a file. It does not sniff wireless traffic, does not generate attacks, and does not touch any network.



\---



\## In plain English



When a device is attacked with a deauthentication flood, an attacker repeatedly sends forged "disconnect" messages, so the device keeps getting knocked off the Wi-Fi.



In the lab data used here, a normal device connects or disconnects about once in any 10-second window. During a flood, the same device logs dozens of events in 10 seconds. The program counts events per device in 10-second windows, and a Decision Tree learns where "normal" ends and "flood" begins. When it flags a window, the program logs an alert.



\## At a glance



| | |

|---|---|

| \*\*Goal\*\* | Detect deauthentication / disassociation floods and raise alerts |

| \*\*Data\*\* | 376,429 access-point log events (244,017 attack, 132,412 normal) |

| \*\*Windows\*\* | 137,625 device-windows of 10 seconds |

| \*\*Model\*\* | scikit-learn Decision Tree (depth 4) |

| \*\*Test accuracy\*\* | 0.9967, against an always-normal baseline of 0.9619 |

| \*\*Mode\*\* | Replay of recorded data |

| \*\*Checks\*\* | 6 of 6 automated checks pass |



\## How it works



```mermaid

flowchart LR

&#x20;   A\[Recorded access-point log] --> B\[Sort by time, group per device<br/>into 10-second windows]

&#x20;   B --> C\[Six features per window]

&#x20;   C --> D\[Decision Tree classifier]

&#x20;   D --> E\[Alert and event log]

```



\*\*Features per window:\*\* event count, events per second, disassociation count, association count, disassociation ratio, burst span (time between the first and last event).



\*\*Not used as a feature:\*\* the device name. Some devices appear in only one class, so the model could learn "device 11 means attack" and score well without learning anything useful.



\*\*The split:\*\* each class is split by time. The earliest 70% of windows train the model (96,336 windows) and the latest 30% test it (41,289 windows). Random splitting would put neighbouring windows from the same attack on both sides and flatter the score. The test set was used once, with no tuning afterwards.



\## Results



Evaluated on the held-out test set (attack = the "positive" class):



| Accuracy | Precision | Recall | F1 |

|:---:|:---:|:---:|:---:|

| 0.9967 | 1.0000 | 0.9128 | 0.9544 |



| | Predicted normal | Predicted attack |

|---|:---:|:---:|

| \*\*True normal\*\* | 39,717 | 0 |

| \*\*True attack\*\* | 137 | 1,435 |



!\[Confusion matrix](results/confusion\_matrix.png)



\*\*Reading the numbers\*\*

\- \*\*Precision 1.0000:\*\* every window the system flagged really was an attack (0 false alarms in this test).

\- \*\*Recall 0.9128:\*\* it caught 1,435 of 1,572 attack windows.

\- \*\*The 137 misses\*\* are all windows with a single event. A single event looks identical to a normal one, so none of these features can catch it. On attack windows with 2 or more events, recall is 1.0000 (diagnostic only).

\- \*\*Accuracy alone is misleading\*\* here, because a model that always says "normal" already scores 0.9619.



\*\*What the tree learned:\*\* roughly, \*at least 2 events and at least 1 disassociation within 10 seconds means attack\*. The event count carries about 96.5% of the model's importance.



\## Example alert



```text

=== REPLAY MODE: recorded data, not live capture ===

\[ALERT] 2022-10-24 12:36:20  device10: possible deauth/disassociation flood - 102 events in 10s (10.2/s), 68 disassociations; classifier predicts attack

```



Repeated flagged windows for the same device are logged but only alert again after 60 recorded seconds of quiet, so one attack does not print hundreds of lines. Every flagged window goes into `logs/alerts.csv`.



\## Quick start (Windows PowerShell)



```powershell

cd wids-project

py -m venv .venv

.\\.venv\\Scripts\\Activate.ps1

pip install -r requirements.txt

mkdir data

Invoke-WebRequest -Uri "https://raw.githubusercontent.com/samsonkg/Wi-Fi-Association\_Disassociation-Dataset/main/Aassociation-Disassociation\_Dataset.csv" -OutFile "data\\Aassociation-Disassociation\_Dataset.csv"

```



Then run the steps in order:



| Step | Command | What it does |

|:---:|---|---|

| 1 | `python src\\inspect\_data.py` | Prints the raw data's columns, labels and time ranges |

| 2 | `python src\\build\_features.py` | Turns events into 10-second windows and features |

| 3 | `python src\\train\_model.py` | Splits by time and trains the Decision Tree |

| 4 | `python src\\evaluate.py` | Calculates the metrics and draws the confusion matrix |

| 5 | `python src\\detect.py --start "2022-10-24 12:30" --end "2022-10-24 14:00"` | Replays an attack period and raises alerts |

| 6 | `python src\\detect.py --start "2022-10-28"` | Replays a normal-only period (expect no alerts) |

| 7 | `python src\\test\_detector.py` | Runs six automated checks |



Add `--delay 0.05` to `detect.py` to slow the replay for a live demo.



\## Project structure



```text

wids-project/

├── src/

│   ├── inspect\_data.py      look at the raw data

│   ├── build\_features.py    events -> windows and features

│   ├── train\_model.py       time-based split + Decision Tree

│   ├── evaluate.py          metrics and confusion matrix

│   ├── detect.py            replay, alerts, event log

│   └── test\_detector.py     automated checks

├── results/                 metrics.json, confusion\_matrix.png, trained model

├── logs/                    alerts.csv (event log from the last replay)

├── data/                    dataset and generated files (not in this repository)

├── requirements.txt

└── README.md

```



\## Limitations



\- \*\*Logs, not frames.\*\* The data is access-point association logs, not raw 802.11 frames, so there is no frame subtype and no signal strength.

\- \*\*One label for two attacks.\*\* Deauthentication and disassociation share the "attack" label, so the model cannot tell them apart.

\- \*\*Easy normal traffic.\*\* Normal events in this lab were scheduled, so every normal window holds exactly one event. The zero false alarms should not be read as real-world performance.

\- \*\*Single-event attack windows\*\* cannot be detected from these features (the 137 misses).

\- \*\*An alert does not name an attacker.\*\* The device in an alert is the one that appears in the log, and MAC addresses can be spoofed. The dataset also anonymises devices as device1 to device16.

\- \*\*One testbed, one dataset.\*\* A long attack session may also straddle the train/test cut.

\- \*\*Row count mismatch.\*\* The copy used here has 376,429 events, while the dataset's own README states 609,560.

\- \*\*Live capture was not attempted.\*\* A check with Npcap's WlanHelper tool on the development laptop returned an error, so monitor-mode support could not be confirmed.



\## Safety and ethics



Only a public, recorded dataset is used. No attack traffic is generated, no network is scanned or captured, and no prevention (WIPS) action is taken. Any future live capture would need to stay inside your own or an explicitly authorised isolated lab.



\## AI assistance



Built with Claude (Anthropic) as a tutor and coding assistant for project planning, dataset research, and drafting the scripts. I ran every script, checked the outputs, and can explain the code and the results.



\## Dataset and references



\- Dataset: \[Wi-Fi Association\_Disassociation Dataset](https://github.com/samsonkg/Wi-Fi-Association\_Disassociation-Dataset) (not redistributed here).

\- Gebresilassie et al., \*Transfer and CNN-Based De-Authentication (Disassociation) DoS Attack Detection in IoT Wi-Fi Networks\*, Electronics 12(17):3731, 2023. doi:10.3390/electronics12173731

\- Kolias et al., \*Intrusion Detection in 802.11 Networks: Empirical Evaluation of Threats and a Public Dataset\*, IEEE Communications Surveys \& Tutorials, 2016 (AWID).

\- Chatzoglou et al., \*Empirical Evaluation of Attacks Against IEEE 802.11 Enterprise Networks: The AWID3 Dataset\*, IEEE Access 9, 2021.

