# Do these in order. Don't skip any.

## Step 0: Get ready (once)
1. Make a folder called exactly `C:\IDS`. Put all these files directly inside it.
2. Install Python from python.org. On the first screen tick **Add python.exe to PATH**.
3. Press the Windows key, type `cmd`, press Enter. Type these two lines, pressing Enter after each:
   - `cd C:\IDS`
   - `pip install -r requirements.txt`
4. In Packet Tracer open **Help > About** and write down the version number.
5. Save a COPY of your .pkt file, and work on the copy.

## Step 1: Make the devices send logs
On R1: click it, open **CLI**, type:

    enable
    configure terminal
    service timestamps log datetime msec
    logging on
    logging trap debugging
    logging host 192.168.10.20
    end
    write memory

Do the same on SW1 and SW2. A switch also needs its own IP. Check with `show ip interface brief`.
Only if Vlan1 has no IP, add one (in `configure terminal`):

- SW1: `interface vlan 1`, `ip address 192.168.10.2 255.255.255.0`, `no shutdown`, `exit`, `ip default-gateway 192.168.10.1`
- SW2: `interface vlan 1`, `ip address 192.168.20.2 255.255.255.0`, `no shutdown`, `exit`, `ip default-gateway 192.168.20.1`

Test: on SW2 type `ping 192.168.10.20` (it must work through your VPN).
Then on the server: **Services > SYSLOG** must be **On** and show messages. Screenshot it.
If Packet Tracer rejects a command, write down which one and continue.

## Step 2: Put the script inside Packet Tracer
1. Menu **Extensions > Scripting > New PT Script Module**.
2. On the info tab give it the name `SyslogExporter` (and an ID such as `edu.ids.syslogexporter`).
3. Open the **Script Engine** tab. Delete what is in `main.js` and paste everything from `exporter.js`.
4. Open **Security Privileges** and tick the ones for reading network information and for file operations.
5. Save, then **Extensions > Scripting > Configure PT Script Modules**, select it, press **Start**.
6. Look in `C:\IDS`. A file `syslog_export.json` should appear.

No file? Open the module's **Debug** window and copy the red/error text. Check the server name at the top of the script matches yours exactly, spaces included.

## Step 3: Collect the logs
In the cmd window: `python collector.py`  (leave it open)
On SW1: `configure terminal`, `interface fa0/2`, `shutdown`, `no shutdown`, `end`.
You should see "saved ... new record(s)", and `raw_syslog.csv` appears.
Restart test: press Ctrl+C, run it again. It must NOT save the old ones again. Screenshot both.
Never keep the CSV open in Excel while it runs.

## Step 4: Record test sessions (this is your dataset)
`session.txt` holds one line: `name,label`. Change it in Notepad and SAVE **before** each test, while the collector is running.
Wait 1 minute between sessions.

| Session line | What you do |
|---|---|
| `normal1,normal` | ping, shut/no shut PC ports, enter and leave config mode |
| `normal2,normal` | same kind of things |
| `normal3,normal` | same kind of things (this one is used for testing) |
| `roguepc1,suspicious` | Rogue PC test below |
| `rogueswitch1,suspicious` | Rogue Switch test below |

Aim for 30 or more records in each normal session. Very small data means weak results; say so in the report.
Records already in the file before you started belong to whatever session.txt said then, so set it first.
Every row in a suspicious session gets the label suspicious, including ordinary ones. State this as label uncertainty.

**Rogue PC:** first run `show port-security interface fa0/1` on SW1 (screenshot). Unplug PC1, connect the Rogue PC to Fa0/1, give it an IP, ping 192.168.10.1. Run the show command and `show interfaces status` again (screenshot).
Recover: reconnect PC1, then `interface fa0/1`, `shutdown`, `no shutdown`.

**Rogue Switch:** check `show running-config` has `spanning-tree bpduguard enable` under Fa0/3 on SW2. Connect the Rogue Switch to **Fa0/3** instead of PC4. Run `show interfaces status` and `show spanning-tree interface fa0/3` (screenshot).
Recover: reconnect PC4, then `interface fa0/3`, `shutdown`, `no shutdown`, and ping.

If Packet Tracer sends NO log for a violation, do not add one by hand. Write it in your report as "seen in CLI only".

## Step 5: Clean and train
    python prepare.py
    python train.py
You get `processed_syslog.csv`, `dataset_summary.txt`, `evaluation.txt` and the model `ids_model.joblib`.

## Step 6: Live detection
Keep Packet Tracer and the collector running. Open a SECOND cmd window: `cd C:\IDS` then `python ids.py`.
The first run also scores old records. Note the time, then repeat a normal test and both rogue tests with NEW session names (`live1,normal`, `live2,suspicious`).
Alerts go to `ids_alerts.csv`. Stop and restart ids.py: no repeated alerts should appear.

## Data dictionary
| Column | Meaning |
|---|---|
| record_key | hash of the original record plus repeat number |
| collected_at | Windows time the collector saved it |
| event_time, source_ip, severity, message | from Packet Tracer; NA if missing |
| original_record | untouched exported record |
| session, label | from session.txt |
| latency_s | export file write to collection (NOT total event delay) |
| message_type | text like LINK-CHANGED; UNKNOWN if not found |
| is_down, is_security, length | taken from message words and size |
| seconds_since_previous, events_last_60s | per session and source, using collection time |
| type_frequency | how common that message type was in training |

## Method (for your report)
- Isolation Forest, because data is small and labels are per session, not per event. It learns only from normal sessions.
- Baseline: flag severity 0-4 or security words.
- Score higher = more unusual. Threshold = 95th percentile of training scores. An alert is not proof of attack.
- Levels: HIGH = model and rule, MEDIUM = rule only, LOW = model only.
- Limitations: tiny dataset; possible overfitting; a log cleared and refilled with an identical record (same time) is skipped; events never sent to Syslog are invisible; records arriving in one poll have nearly equal collection times.

## Results table (fill with what you really saw)
| Test | Expected | Actual | Pass/Fail | Screenshot |
|---|---|---|---|---|
| Connectivity ping/traceroute | replies | | | |
| Port security, BPDU guard | port protected | | | |
| NTP (`show ntp status`) | synchronized | | | |
| Syslog on server | messages from R1, SW1, SW2 | | | |
| Automatic collection | CSV fills by itself | | | |
| Collector restart | no duplicates | | | |
| Training and model loading | files created | | | |
| Normal traffic | few or no alerts | | | |
| Rogue PC | CLI evidence, alert if logged | | | |
| Rogue Switch | err-disabled, alert if logged | | | |
| IDS restart | no repeated alerts | | | |
