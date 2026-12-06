"""Local telemetry; no synthetic traffic or external reputation requests."""
import csv
import math
from pathlib import Path
import joblib
from sklearn.ensemble import IsolationForest
import numpy as np
from reviews import ReviewStore
import io
import ipaddress
import platform
import subprocess
import time
from collections import Counter, deque
from datetime import datetime, timezone
from threading import Event, RLock, Thread

import psutil


def parse_lsof(output):
    records = []
    pid, process, fd = None, '', ''
    for line in output.splitlines():
        if not line:
            continue
        tag, value = line[0], line[1:]
        if tag == 'p':
            pid = int(value)
        elif tag == 'c':
            process = value
        elif tag == 'f':
            fd = value
        elif tag == 'n' and '->' in value:
            local, remote = value.split('->', 1)
            host, port = remote.rsplit(':', 1)
            records.append({'id': f'{pid}:{fd}:{value}', 'pid': pid, 'process': process,
                            'local': local, 'remote': remote, 'remote_ip': host.strip('[]'),
                            'remote_port': int(port), 'protocol': 'TCP', 'state': 'ESTABLISHED'})
    return records


def assess(records):
    """Triage indicators, not malware verdicts or model predictions."""
    destinations = {}
    for record in records:
        destinations.setdefault(record['pid'], set()).add(record['remote_ip'])
    for record in records:
        reasons = []
        port = record['remote_port']
        if port in (21, 23):
            reasons.append('Remote service commonly uses unencrypted FTP/Telnet; verify the application.')
        if port in (4444, 5555):
            reasons.append('Unusual remote service port; verify the destination and owning application.')
        try:
            addr = ipaddress.ip_address(record['remote_ip'].split('%')[0])
            record['scope'] = 'Local' if addr.is_private or addr.is_link_local or addr.is_loopback else 'Internet'
        except ValueError:
            record['scope'] = 'Unknown'
        if port in (3389, 5900) and record['scope'] == 'Internet':
            reasons.append('Remote desktop connection to a public address; confirm it is expected.')
        if len(destinations[record['pid']]) >= 30:
            reasons.append('This process connects to at least 30 distinct addresses; review its activity.')
        record['findings'] = reasons
        record['assessment'] = 'Review' if reasons else 'No rule match'
        record['service'] = {443: 'HTTPS', 80: 'HTTP', 22: 'SSH', 53: 'DNS', 993: 'IMAPS',
                             5432: 'PostgreSQL', 3389: 'RDP', 5900: 'VNC', 21: 'FTP', 23: 'Telnet'}.get(port, f'TCP {port}')
    return records


class Monitor:
    def __init__(self, interval=2):
        self.interval = interval
        self.lock = RLock()
        self.stop_event = Event()
        self.thread = None
        self.enabled = True
        self.history = deque(maxlen=90)
        self.records = []
        self.processes = []
        self.error = None
        self.updated = None
        self.previous = None
        self.previous_processes = {}
        self.seen = set()
        self.first_seen = {}
        self.events = deque(maxlen=100)
        self.started = time.monotonic()
        self.training_samples = deque(maxlen=10000)
        self.rounds = 0
        self.baseline = None
        self.baseline_stats = None
        self.baseline_samples = 0
        self.baseline_mode = 'Observed activity'
        self.baseline_trained_at = None
        self.baseline_path = Path(__file__).resolve().parent / 'logs' / 'local_baseline.joblib'
        self.reviews = ReviewStore(self.baseline_path.parent / 'analyst_reviews.sqlite3')
        if self.baseline_path.exists():
            try:
                saved = joblib.load(self.baseline_path)
                self.baseline = saved['model']
                self.baseline_trained_at = saved['trained_at']
                self.baseline_stats = saved.get('stats')
                self.baseline_samples = saved.get('samples', 0)
                self.baseline_mode = saved.get('mode', 'Observed activity')
            except Exception:
                pass

    def start(self):
        with self.lock:
            if self.thread is None or not self.thread.is_alive():
                self.thread = Thread(target=self.run, daemon=True, name='local-network-monitor')
                self.thread.start()

    def connections(self):
        if platform.system() == 'Darwin':
            result = subprocess.run(['/usr/sbin/lsof', '-nP', '-iTCP', '-sTCP:ESTABLISHED', '-FpcnT'],
                                    capture_output=True, text=True, timeout=8)
            if result.returncode not in (0, 1) or (result.returncode == 1 and result.stderr):
                raise RuntimeError(result.stderr.strip() or 'Connection collection failed')
            return parse_lsof(result.stdout)
        result = []
        for c in psutil.net_connections(kind='tcp'):
            if c.raddr and c.status == 'ESTABLISHED':
                try:
                    name = psutil.Process(c.pid).name() if c.pid else 'Unknown'
                except psutil.Error:
                    name = 'Unknown'
                result.append({'id': f'{c.pid}:{c.fd}:{c.laddr}:{c.raddr}', 'pid': c.pid,
                               'process': name, 'local': f'{c.laddr.ip}:{c.laddr.port}',
                               'remote': f'{c.raddr.ip}:{c.raddr.port}', 'remote_ip': c.raddr.ip,
                               'remote_port': c.raddr.port, 'protocol': 'TCP', 'state': c.status})
        return result

    def process_bytes(self):
        if platform.system() != 'Darwin':
            return []
        result = subprocess.run(['/usr/bin/nettop', '-P', '-L', '1', '-n', '-x', '-J', 'bytes_in,bytes_out'],
                                capture_output=True, text=True, timeout=8, check=True)
        output = []
        for row in csv.reader(io.StringIO(result.stdout)):
            if len(row) < 3 or '.' not in row[0]:
                continue
            name, pid = row[0].rsplit('.', 1)
            try:
                output.append({'pid': int(pid), 'process': name, 'received': int(row[1]), 'sent': int(row[2])})
            except ValueError:
                continue
        return output

    def sample(self):
        records = assess(self.connections())
        now = time.monotonic()
        stamp = datetime.now(timezone.utc).isoformat()
        # Exclude loopback, VPN and tunnel counters to avoid counting one transfer twice.
        interfaces = psutil.net_io_counters(pernic=True)
        physical = [v for k, v in interfaces.items() if k.startswith(('en', 'eth', 'wlan', 'Wi-Fi', 'Ethernet'))]
        if not physical:
            physical = [v for k, v in interfaces.items() if not k.startswith(('lo', 'utun', 'tun', 'bridge'))]
        received = sum(v.bytes_recv for v in physical)
        sent = sum(v.bytes_sent for v in physical)
        dt = now - self.previous[0] if self.previous else 0
        down = max(0, received - self.previous[1]) / dt if dt else 0
        up = max(0, sent - self.previous[2]) / dt if dt else 0
        self.previous = (now, received, sent)
        try:
            processes = self.process_bytes()
            process_error = None
        except (subprocess.SubprocessError, OSError) as exc:
            processes, process_error = [], str(exc)
        counts = Counter(r['pid'] for r in records)
        for process in processes:
            owner = next((r for r in records if r['pid'] == process['pid']), None)
            if owner:
                process['process'] = owner['process']
            old = self.previous_processes.get(process['pid'])
            process['down'] = max(0, process['received'] - old[0]) / dt if old and dt else 0
            process['up'] = max(0, process['sent'] - old[1]) / dt if old and dt else 0
            process['connections'] = counts[process['pid']]
        self.previous_processes = {p['pid']: (p['received'], p['sent']) for p in processes}
        processes.sort(key=lambda p: (p['down'] + p['up'], p['received'] + p['sent']), reverse=True)
        current = {r['id'] for r in records}
        with self.lock:
            for r in records:
                r['first_seen'] = self.first_seen.setdefault(r['id'], stamp)
                if r['id'] not in self.seen:
                    self.events.appendleft({'time': stamp, 'process': r['process'], 'remote': r['remote'],
                                            'message': 'Connection observed', 'assessment': r['assessment']})
            self.first_seen = {k: v for k, v in self.first_seen.items() if k in current}
            self.seen = current
            self.rounds += 1
            for process in processes:
                if process['connections'] or process['down'] or process['up']:
                    vector = self.features(process, records)
                    self.training_samples.append({'process': process['process'], 'vector': vector})
            if self.baseline is not None and processes:
                for process in processes:
                    active = process['connections'] or process['down'] or process['up']
                    vector = self.features(process, records)
                    score = float(self.baseline.decision_function([vector])[0]) if active else 0
                    process['anomaly'] = bool(active and score < 0)
                    process['anomaly_score'] = round(score, 4)
                    process['active'] = bool(active)
                    process['explanation'] = self.explain(vector) if active else ['No network activity in this sample.']
            self.records, self.processes = records, processes
            self.history.append({'time': stamp, 'down': round(down, 2), 'up': round(up, 2), 'connections': len(records)})
            self.updated = stamp
            self.error = None
            self.process_error = process_error

    @staticmethod
    def features(process, records):
        peers = {r['remote_ip'] for r in records if r['pid'] == process['pid']}
        return [math.log1p(process['down']), math.log1p(process['up']),
                math.log1p(process['connections']), math.log1p(len(peers))]

    def explain(self, vector):
        if not self.baseline_stats:
            return ['Isolation Forest evaluated bandwidth, connection count, and distinct peers. Retrain to add baseline comparisons.']
        names = ['download rate', 'upload rate', 'connection count', 'distinct peer count']
        medians = self.baseline_stats['medians']
        deviations = sorted(range(4), key=lambda i: abs(vector[i] - medians[i]), reverse=True)[:2]
        reasons = []
        for i in deviations:
            observed, typical = np.expm1(vector[i]), np.expm1(medians[i])
            unit = ' B/s' if i < 2 else ''
            reasons.append(f'{names[i].capitalize()}: {observed:.1f}{unit}; baseline median {typical:.1f}{unit}.')
        return reasons

    def train_baseline(self):
        with self.lock:
            observations = list(self.training_samples)
            rounds = self.rounds
        reviews = self.reviews.all()
        suspicious = {r['process'] for r in reviews if r['disposition'] == 'suspicious'}
        expected = {r['process'] for r in reviews if r['disposition'] == 'expected'} - suspicious
        eligible = [o for o in observations if o['process'] not in suspicious]
        confirmed = [o for o in eligible if o['process'] in expected]
        mode = 'Analyst-confirmed expected processes' if len(confirmed) >= 30 else 'Observed activity, excluding analyst-flagged processes'
        samples = [o['vector'] for o in (confirmed if len(confirmed) >= 30 else eligible)]
        if len(samples) < 30 or rounds < 3:
            raise ValueError('Collect at least 3 refresh cycles and 30 eligible process observations before training.')
        model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
        model.fit(samples)
        trained_at = datetime.now(timezone.utc).isoformat()
        stats = {'medians': np.median(samples, axis=0).tolist()}
        self.baseline_path.parent.mkdir(exist_ok=True)
        joblib.dump({'model': model, 'trained_at': trained_at, 'stats': stats,
                     'samples': len(samples), 'mode': mode}, self.baseline_path)
        with self.lock:
            self.baseline, self.baseline_trained_at = model, trained_at
            self.baseline_stats, self.baseline_samples, self.baseline_mode = stats, len(samples), mode
        return {'message': f'Trained on {len(samples)} real observations. {mode}. Anomalies are review signals, not attack verdicts.'}

    def save_review(self, connection_id, disposition, note):
        with self.lock:
            record = next((dict(r) for r in self.records if r['id'] == connection_id), None)
            if record is None:
                raise LookupError('This connection has closed. Select a current connection to review.')
            process = next((dict(p) for p in self.processes if p['pid'] == record['pid']), {})
        self.reviews.save(record, disposition, note, {'connection': record, 'process': process})
        return {'message': 'Analyst review saved. Retrain the baseline to apply this feedback to learning.'}

    def run(self):
        while not self.stop_event.is_set():
            if self.enabled:
                try:
                    self.sample()
                except Exception as exc:
                    with self.lock:
                        self.error = str(exc)
            self.stop_event.wait(self.interval)

    def snapshot(self):
        review_map = self.reviews.mapping()
        with self.lock:
            records = []
            for record in self.records:
                row = dict(record)
                row['review'] = review_map.get(self.reviews.identity(record))
                process = next((p for p in self.processes if p['pid'] == record['pid']), {})
                row['ai'] = {'anomaly': process.get('anomaly', False), 'score': process.get('anomaly_score'),
                             'explanation': process.get('explanation', []), 'ready': self.baseline is not None}
                records.append(row)
            last = self.history[-1] if self.history else {'down': 0, 'up': 0}
            return {'enabled': self.enabled, 'updated': self.updated, 'error': self.error,
                    'process_error': getattr(self, 'process_error', None),
                    'source': 'macOS lsof / nettop / interface counters' if platform.system() == 'Darwin' else 'OS connection and interface counters',
                    'coverage': 'Established TCP connections visible to your user. Bandwidth uses physical interface counters. Process counters include OS-visible processes.',
                    'connections': records, 'processes': self.processes[:30], 'history': list(self.history),
                    'baseline': {'ready': self.baseline is not None, 'trained_at': self.baseline_trained_at,
                        'observations': len(self.training_samples), 'can_train': len(self.training_samples) >= 30 and self.rounds >= 3,
                        'method': 'Isolation Forest · local process behavior',
                        'training_samples': self.baseline_samples, 'training_mode': self.baseline_mode,
                        'validation': 'Unsupervised local baseline; no labeled attack accuracy has been established.',
                        'anomalies': sum(p.get('anomaly', False) for p in self.processes)},
                    'reviews': {'total': len(review_map),
                        'expected': sum(r['disposition'] == 'expected' for r in review_map.values()),
                        'suspicious': sum(r['disposition'] == 'suspicious' for r in review_map.values())},
                    'events': list(self.events), 'summary': {'connections': len(self.records),
                    'processes': len({r['pid'] for r in self.records}), 'destinations': len({r['remote_ip'] for r in self.records}),
                    'findings': sum(bool(r['findings']) for r in self.records), 'down': last['down'], 'up': last['up']}}
