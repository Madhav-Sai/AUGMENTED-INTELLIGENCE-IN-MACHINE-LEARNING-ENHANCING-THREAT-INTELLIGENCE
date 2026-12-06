import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'application'))
from telemetry import Monitor, parse_lsof, assess
from reviews import ReviewStore


class TelemetryTests(unittest.TestCase):
    def test_lsof_ipv4_ipv6_and_multiple_processes(self):
        records = parse_lsof('p101\ncBrowser\nf12\nn10.0.0.2:50000->1.1.1.1:443\nTST=ESTABLISHED\np102\ncAgent\nf9\nn[::1]:40000->[::1]:5432\n')
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['remote_port'], 443)
        self.assertEqual(records[1]['remote_ip'], '::1')
        self.assertEqual(records[1]['pid'], 102)
        self.assertNotEqual(records[0]['id'], records[1]['id'])

    def test_rules_explain_review_without_claiming_threat(self):
        records = parse_lsof('p101\ncBrowser\nf12\nn10.0.0.2:50000->1.1.1.1:443\nf13\nn10.0.0.2:50001->8.8.8.8:23\n')
        results = assess(records)
        self.assertEqual(results[0]['assessment'], 'No rule match')
        self.assertEqual(results[1]['assessment'], 'Review')
        self.assertIn('unencrypted', results[1]['findings'][0])
        self.assertEqual(results[0]['scope'], 'Internet')

    def test_analyst_feedback_persists_and_changes_training(self):
        with tempfile.TemporaryDirectory() as directory:
            store = ReviewStore(Path(directory) / 'reviews.sqlite3')
            record = parse_lsof('p101\ncBrowser\nf12\nn10.0.0.2:50000->1.1.1.1:443\n')[0]
            store.save(record, 'suspicious', 'Unknown destination', {})
            self.assertEqual(ReviewStore(store.path).all()[0]['note'], 'Unknown destination')
            monitor = Monitor()
            monitor.reviews = store
            monitor.baseline_path = Path(directory) / 'baseline.joblib'
            monitor.rounds = 3
            monitor.training_samples.extend([{'process':'Browser','vector':[2,2,2,2]} for _ in range(40)])
            with self.assertRaises(ValueError):
                monitor.train_baseline()
            store.save(record, 'expected', 'Approved service', {})
            monitor.train_baseline()
            self.assertEqual(monitor.baseline_samples, 40)
            self.assertIn('Analyst-confirmed', monitor.baseline_mode)
            store.save(record, 'unreviewed', '', {})
            self.assertEqual(store.all(), [])
            with self.assertRaises(ValueError):
                store.save(record, 'safe forever', '', {})

    def test_review_api_validation_and_persistence(self):
        import app as application
        with tempfile.TemporaryDirectory() as directory:
            monitor = Monitor()
            monitor.reviews = ReviewStore(Path(directory) / 'reviews.sqlite3')
            monitor.records = assess(parse_lsof('p101\ncBrowser\nf12\nn10.0.0.2:50000->1.1.1.1:443\n'))
            monitor.records[0]['first_seen'] = '2026-12-06T00:00:00+00:00'
            client = application.app.test_client()
            with patch.object(application, 'monitor', monitor):
                self.assertEqual(client.post('/api/reviews', json={'connection_id':'missing','disposition':'expected'}).status_code, 404)
                record = monitor.records[0]
                self.assertEqual(client.post('/api/reviews', json={'connection_id':record['id'],'disposition':'invalid'}).status_code, 400)
                response = client.post('/api/reviews', json={'connection_id':record['id'],'disposition':'expected','note':'Approved service'})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(client.get('/api/reviews').json['reviews'][0]['note'], 'Approved service')
                snapshot = monitor.snapshot()
                self.assertEqual(snapshot['connections'][0]['review']['disposition'], 'expected')
                self.assertEqual(snapshot['reviews']['expected'], 1)

    def test_rates_counters_and_baseline_training(self):
        monitor = Monitor()
        monitor.baseline = None
        monitor.baseline_trained_at = None
        records = parse_lsof('p101\ncBrowser\nf12\nn10.0.0.2:50000->1.1.1.1:443\n')
        counters = [SimpleNamespace(bytes_recv=1000, bytes_sent=500), SimpleNamespace(bytes_recv=5000, bytes_sent=2500)]
        with patch.object(monitor, 'connections', return_value=records), patch.object(monitor, 'process_bytes', return_value=[{'pid':101,'process':'Browser','received':1000,'sent':500}]), patch('telemetry.time.monotonic', side_effect=[10,12]), patch('telemetry.psutil.net_io_counters', side_effect=[{'en0':counters[0]}, {'en0':counters[1]}]):
            monitor.sample()
            self.assertEqual(monitor.snapshot()['summary']['down'], 0)
            monitor.sample()
            self.assertEqual(monitor.snapshot()['summary']['down'], 2000)
            self.assertEqual(monitor.snapshot()['summary']['up'], 1000)
        with self.assertRaises(ValueError):
            monitor.train_baseline()
        monitor.training_samples.extend([{'process':'Test process','vector':[i/10, i/20, 1, 1]} for i in range(50)])
        monitor.rounds = 3
        with tempfile.TemporaryDirectory() as directory:
            monitor.baseline_path = Path(directory) / 'baseline.joblib'
            result = monitor.train_baseline()
            self.assertTrue(monitor.baseline_path.exists())
            self.assertTrue(monitor.snapshot()['baseline']['ready'])
            self.assertIn('Trained', result['message'])

if __name__ == '__main__':
    unittest.main()
