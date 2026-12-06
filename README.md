# Augmented Intelligence in Machine Learning: Enhancing Threat Intelligence

A working local application combining live network telemetry, an Isolation Forest anomaly detector, explainable review signals, and persistent analyst feedback.

## Run

```sh
./run.sh
```

Open **http://127.0.0.1:5050** for the SIEM-style console: live bandwidth graphs, real connection events, classification distributions, persistent flow history, and an alert queue with acknowledge/resolve actions. The monitor starts automatically and refreshes every two seconds. The analyst feedback workspace is at `/monitor`. Set `PORT` to use a different port. The server binds to localhost with debug mode disabled.

For manual setup:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python application/app.py
```

## Augmented intelligence workflow

1. **Observe:** overview shows actual established TCP connections, download/upload rates, applications, and peers. Search and filter connections; inspect an endpoint to see its evidence.
2. **Learn:** under **Model & data**, train the local Isolation Forest after at least three collection cycles and 30 active process observations. Its features are log-transformed per-process download rate, upload rate, connection count, and distinct peer count. The saved model reloads on restart. Network inactivity is excluded from anomaly assessment.
3. **Investigate:** review negative model decision scores, measured features versus baseline medians, and transparent connection rules. Scores are not attack probabilities. Feature comparisons are context, not causal model explanations.
4. **Review:** open a connection, mark it **Expected activity** or **Suspicious**, and add investigation notes. SQLite stores decisions and observed evidence locally. Decisions apply to the application, destination IP, and port, across sessions.
5. **Improve:** retrain to exclude every process with an analyst-flagged suspicious connection. Once 30 observations of analyst-confirmed expected processes are available, training uses those processes. Until then it uses observed activity excluding flagged processes. The training mode and sample count are visible.

The model uses 150 Isolation Forest estimators and a 5% training-set contamination parameter; this setting does not establish a real-world attack prevalence or detection accuracy. The initial short baseline is for exploration. Representative normal usage and independent labeled attack evaluation are required to assess detection quality. It does not replace analyst judgment or an endpoint protection product.

**Processes**, **Findings**, **CSV export**, **Pause/Resume**, connection search, and connection details work with the live collector. The main dashboard contains no synthetic traffic. Connection rules flag unencrypted-service ports, unusual service ports, public remote-desktop connections, and high peer counts as review indicators, not confirmed attacks.

## Data sources and limitations

- On macOS, `lsof` supplies established TCP sessions visible to the current user. `nettop` supplies process traffic counters. Names from the connection table override truncated counter names when possible.
- Physical-interface byte counters supply live bandwidth; VPN/tunnel/loopback interfaces are excluded to reduce double counting. Hardware bridge configurations may have different coverage.
- Per-process rates begin after the second sample. Process totals are OS counter totals, not session totals. Rates measure elapsed collection time, which may exceed two seconds if OS commands are slow.
- Process telemetry can include OS-visible processes outside the connection table. The overview's process count counts owners of visible established TCP connections.
- Raw packet capture remains available through the legacy `/api/capture` endpoint. macOS requires capture privileges; the main live monitor works without them. UDP and packet payload inspection are not part of the main connection view.
- Live history retains the latest 90 samples in memory. Pausing preserves the latest snapshot. Analyst decisions and the trained baseline persist under `application/logs/`.

## Recovered original IDS

The missing original classifier and preprocessing pipeline have now been recovered from [HoangNV2001/Real-time-IDS](https://github.com/HoangNV2001/Real-time-IDS), revision `c51564c3c40f8cfdc511c947139502097402224d`. The supplied autoencoder and explainer are byte-for-byte matches to that source. Downloaded files were verified against Git blob hashes; provenance is recorded in `application/models/RECOVERY.json`. This identifies a matching source lineage, not proof of the exact submitted UI.

Open **http://127.0.0.1:5050/recovered-ids** for the recovered source-IP graph, captured flow table, classification events, and packet-capture controls. You can upload a PCAP/PCAPNG file without capture privileges (16 MB / 25,000 packets per request). Original model classifications and reconstructed feature errors appear on flow details with LIME explanations. The recovered Random Forest exposes Benign, Botnet, DDoS, DoS, FTP-Patator, Probe, SSH-Patator, and Web Attack classes. Model labels are predictions and have not been independently validated on current traffic.

The compatible runtime is `.venv-ids` with Python 3.11, scikit-learn 1.2.0, NumPy 1.24.3, and TensorFlow 2.15.1. `run.sh` prefers this environment when present; `run-ids.sh` launches it directly. `requirements-ids-lock.txt` records its installed versions. The Python 3.14 environment does not support these legacy artifacts and is retained for the standalone connection monitor.

The complete recovered upstream files are retained under ignored `recovery/original-ids/`. Original authorship is preserved in the recovered dashboard and source metadata. The analyst connection-monitor workflow remains separately available on `/monitor`. The original recovered source layout is available on `/original-source-dashboard`; the main SIEM console is on `/` and `/recovered-ids`.

## Verify

```sh
.venv-ids/bin/python -B -m unittest discover -s tests -v
.venv/bin/python -m pip check
node --check application/static/dashboard.js
```

Tests cover IPv4/IPv6 connection parsing, rule rationale, measured rate calculations, baseline training, durable analyst reviews, and feedback-driven training exclusions. `requirements-lock.txt` records the versions installed in the verified local Python 3.14 environment.

## Live packet capture on macOS

Normal-user operation supports live OS telemetry and PCAP analysis. macOS denies access to `/dev/bpf0` without elevated privileges. To run a separate live packet-capture instance, use the following from the project directory and enter your administrator password in Terminal:

```sh
sudo env PORT=5051 PYTHONDONTWRITEBYTECODE=1 .venv-ids/bin/python application/app.py
```

Open http://127.0.0.1:5051 and select **Start packet capture**. This does not permanently alter device permissions. The ordinary instance remains on port 5050. Use only one instance for packet classification/import at a time because both use the same persistent event database.

Compatibility repair: the saved LIME artifact embeds Python 3.9 callbacks. `model_compat.py` rebuilds its kernel and binning callbacks using their saved numerical parameters so Python 3.11 can use the original statistics safely. The autoencoder uses the original weights via eager Keras inference. The end-to-end test covers model loading, PCAP feature extraction, classification, graph events, LIME output and autoencoder output.
