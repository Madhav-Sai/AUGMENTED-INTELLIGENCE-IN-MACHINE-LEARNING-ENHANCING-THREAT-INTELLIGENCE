import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'application'))
from ids_events import EventStore


class EventTests(unittest.TestCase):
    def test_persistent_alert_lifecycle(self):
        with tempfile.TemporaryDirectory() as folder:
            store=EventStore(Path(folder)/'events.sqlite3')
            event={'flow_id':1,'time':'2026-12-06T10:00:00','src':'192.0.2.1','dst':'198.51.100.1',
                   'label':'DDoS','confidence':.8,'risk':'High','source':'Imported capture'}
            store.add(event,[1])
            self.assertEqual(EventStore(store.path).summary()['open_alerts'],1)
            self.assertTrue(store.update(1,'acknowledged'))
            self.assertTrue(store.update(1,'resolved'))
            self.assertEqual(store.summary()['open_alerts'],0)
            self.assertEqual(json.loads(store.recent()[0]['row_json']),[1])
            with self.assertRaises(ValueError):store.update(1,'invalid')

    def test_original_models_capture_and_explanation_pipeline(self):
        import app as application
        import pandas as pd
        from scapy.layers.inet import IP,TCP
        from scapy.utils import wrpcap
        self.assertTrue(all(x is not None for x in (application.classifier,application.ae_scaler,application.ae_model,application.explainer)))
        with tempfile.TemporaryDirectory() as folder:
            store=EventStore(Path(folder)/'events.sqlite3')
            packets=[]
            for i,flag in enumerate(('S','A','F')):
                packet=IP(src='192.0.2.10',dst='198.51.100.20')/TCP(sport=50000,dport=443,flags=flag)
                packet.time=1700000000+i*.1;packets.append(packet)
            path=Path(folder)/'fixture.pcap';wrpcap(str(path),packets)
            with patch.object(application,'ids_store',store),patch.object(application,'flow_df',pd.DataFrame(columns=application.cols)),patch.object(application,'flow_count',0),patch.object(application,'current_flows',{}),patch.object(application,'src_ip_dict',{}):
                client=application.app.test_client()
                socket=application.socketio.test_client(application.app,namespace='/test')
                result=client.post('/api/pcap',data={'file':(io.BytesIO(path.read_bytes()),'fixture.pcap')},content_type='multipart/form-data')
                self.assertEqual(result.status_code,200,result.json)
                self.assertEqual(result.json['flows'],1)
                self.assertEqual(result.json['packet_errors'],0)
                status=client.get('/api/ids').json
                self.assertTrue(status['classifier_ready'] and status['explanations_ready'])
                self.assertIn(status['events'][0]['label'],status['classes'])
                self.assertEqual(store.summary()['total'],1)
                self.assertTrue(any(e['name']=='newresult' for e in socket.get_received('/test')))
                detail=client.get('/flow-detail?flow_id=1')
                self.assertEqual(detail.status_code,200)
                self.assertIn(b'LIME',detail.data)
                self.assertEqual(client.get('/').status_code,200)
                self.assertEqual(client.get('/original-source-dashboard').status_code,200)
                self.assertEqual(client.post('/api/pcap').status_code,400)
                self.assertEqual(client.post('/api/pcap',data={'file':(io.BytesIO(b'not a capture'),'bad.pcap')},content_type='multipart/form-data').status_code,400)
                self.assertEqual(client.post('/api/ids/alerts/999',json={'status':'invalid'}).status_code,400)
                socket.disconnect(namespace='/test')

if __name__=='__main__':unittest.main()
