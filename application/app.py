from flask_socketio import SocketIO, emit
from flask import Flask, render_template, request, Response
from telemetry import Monitor
from model_compat import repair_explainer
from ids_events import EventStore
import io
from random import random
from time import sleep
from threading import Thread, Event, RLock
from pathlib import Path
from datetime import datetime
import os

from scapy.sendrecv import sniff
from scapy.utils import PcapReader
from tempfile import NamedTemporaryFile
from collections import deque

from flow.Flow import Flow
from flow.PacketInfo import PacketInfo

import numpy as np
import pickle
import csv
import traceback

import json
import pandas as pd

# from models.AE import *

from scipy.stats import norm

import ipaddress
from urllib.request import urlopen


import joblib

import plotly
import plotly.graph_objs

import warnings
warnings.filterwarnings("ignore")

def ipInfo(addr=''):
    try:
        if addr == '':
            url = 'https://ipinfo.io/json'
        else:
            url = 'https://ipinfo.io/' + addr + '/json'
        res = urlopen(url)
        #response from url(if res==None then check connection)
        data = json.load(res)
        #will load the json response into data
        return data['country']
    except Exception:
        return None
__author__ = 'hoang'


app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
app.config['DEBUG'] = False

#turn the flask app into a socketio app
socketio = SocketIO(app, async_mode='threading', logger=True, engineio_logger=True)

#random result Generator Thread
thread = Thread()
thread_stop_event = Event()

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / 'logs'
LOG_DIR.mkdir(exist_ok=True)
f = open(LOG_DIR / "output_logs.csv", 'a', buffering=1)
w = csv.writer(f)
f2 = open(LOG_DIR / "input_logs.csv", 'a', buffering=1)
w2 = csv.writer(f2)
state_lock = RLock()
capture_status = {'running': False, 'message': 'Capture is stopped.'}
ids_events = deque(maxlen=500)
replay_lock = RLock()
packet_errors = 0
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

cols = ['FlowID',
'FlowDuration',
'BwdPacketLenMax',
'BwdPacketLenMin',
'BwdPacketLenMean',
'BwdPacketLenStd',
'FlowIATMean',
'FlowIATStd',
'FlowIATMax',
'FlowIATMin',
'FwdIATTotal',
'FwdIATMean',
'FwdIATStd',
'FwdIATMax',
'FwdIATMin',
'BwdIATTotal',
'BwdIATMean',
'BwdIATStd',
'BwdIATMax',
'BwdIATMin',
'FwdPSHFlags',
'FwdPackets_s',
'MaxPacketLen',
'PacketLenMean',
'PacketLenStd',
'PacketLenVar',
'FINFlagCount',
'SYNFlagCount',
'PSHFlagCount',
'ACKFlagCount',
'URGFlagCount',
'AvgPacketSize',
'AvgBwdSegmentSize',
'InitWinBytesFwd',
'InitWinBytesBwd',
'ActiveMin',
'IdleMean',
'IdleStd',
'IdleMax',
'IdleMin',
'Src',
'SrcPort',
'Dest',
'DestPort',
'Protocol',
'FlowStartTime',
'FlowLastSeen',
'PName',
'PID',
'Classification',
'Probability',
'Risk']

ae_features = np.array(['FlowDuration',
'BwdPacketLengthMax',
'BwdPacketLengthMin',
'BwdPacketLengthMean',
'BwdPacketLengthStd',
'FlowIATMean',
'FlowIATStd',
'FlowIATMax',
'FlowIATMin',
'FwdIATTotal',
'FwdIATMean',
'FwdIATStd',
'FwdIATMax',
'FwdIATMin',
'BwdIATTotal',
'BwdIATMean',
'BwdIATStd',
'BwdIATMax',
'BwdIATMin',
'FwdPSHFlags',
'FwdPackets/s',
'PacketLengthMax',
'PacketLengthMean',
'PacketLengthStd',
'PacketLengthVariance',
'FINFlagCount',
'SYNFlagCount',
'PSHFlagCount',
'ACKFlagCount',
'URGFlagCount',
'AveragePacketSize',
'BwdSegmentSizeAvg',
'FWDInitWinBytes',
'BwdInitWinBytes',
'ActiveMin',
'IdleMean',
'IdleStd',
'IdleMax',
'IdleMin'])

flow_count = 0
flow_df = pd.DataFrame(columns =cols)
ids_store = EventStore(LOG_DIR / 'ids_events.sqlite3')
flow_count = ids_store.summary()['max_id']
for saved_event in reversed(ids_store.recent(2000)):
    flow_df.loc[saved_event['id']] = json.loads(saved_event['row_json'])


src_ip_dict = {}

current_flows = {}
FlowTimeout = 600

# The dashboard remains usable when optional trained artifacts are absent.
classifier = ae_scaler = ae_model = explainer = None
model_errors = []
try:
    with open(BASE_DIR / 'models/model.pkl', 'rb') as model_file:
        classifier = pickle.load(model_file)
except Exception as exc:
    model_errors.append(f'Classifier unavailable: {exc}')
try:
    if not (BASE_DIR / 'models/preprocess_pipeline_AE_39ft.save').exists():
        raise FileNotFoundError('models/preprocess_pipeline_AE_39ft.save')
    from tensorflow import keras
    import dill
    ae_scaler = joblib.load(BASE_DIR / 'models/preprocess_pipeline_AE_39ft.save')
    ae_model = keras.models.load_model(BASE_DIR / 'models/autoencoder_39ft.hdf5', compile=False)
    with open(BASE_DIR / 'models/explainer', 'rb') as model_file:
        explainer = repair_explainer(dill.load(model_file))
except Exception as exc:
    model_errors.append(f'Explanations unavailable: {exc}')


def classify(features, source='Live capture'):
    global flow_count
    values = np.asarray(features[:39], dtype=float)
    if len(features) != 48 or not np.isfinite(values).all():
        return
    label, probability, risk = 'Unclassified', None, 'Unavailable'
    if classifier is not None:
        label = str(classifier.predict([values])[0])
        probabilities = classifier.predict_proba([values])[0]
        probability = float(max(probabilities))
        benign = next((i for i, c in enumerate(classifier.classes_) if str(c).lower() == 'benign'), None)
        if benign is not None:
            score = 1 - float(probabilities[benign])
            risk = ('Very High' if score > .8 else 'High' if score > .6 else
                    'Medium' if score > .4 else 'Low' if score > .2 else 'Minimal')
    with state_lock:
        flow_count += 1
        row = [flow_count] + values.tolist() + list(features[39:]) + [label, probability, risk]
        flow_df.loc[flow_count] = row
        # Keep dashboard memory bounded during long captures.
        if len(flow_df) > 2000:
            flow_df.drop(flow_df.index[0], inplace=True)
        src_ip_dict[str(features[39])] = src_ip_dict.get(str(features[39]), 0) + 1
        w.writerow([datetime.now().isoformat(), source] + row)
        w2.writerow(values.tolist())
        event = {'time': datetime.now().isoformat(), 'flow_id': flow_count,
                 'src': str(features[39]), 'dst': str(features[41]), 'label': label,
                 'confidence': probability, 'risk': risk, 'source': source}
        ids_store.add(event, row)
        ids_events.appendleft(event)
        ips = [{'SourceIP': ip, 'count': count} for ip, count in src_ip_dict.items()]
        socketio.emit('newresult', {'result': [flow_count] + [str(x) if x is not None else '' for x in features[39:]] +
                      [label, probability if probability is not None else 'Unavailable', risk], 'ips': ips}, namespace='/test')
    return row

def newPacket(p, source='Live capture'):
    global packet_errors
    try:
        packet = PacketInfo()
        packet.setDest(p)
        packet.setSrc(p)
        packet.setSrcPort(p)
        packet.setDestPort(p)
        packet.setProtocol(p)
        packet.setTimestamp(p)
        packet.setPSHFlag(p)
        packet.setFINFlag(p)
        packet.setSYNFlag(p)
        packet.setACKFlag(p)
        packet.setURGFlag(p)
        packet.setRSTFlag(p)
        packet.setPayloadBytes(p)
        packet.setHeaderBytes(p)
        packet.setPacketSize(p)
        packet.setWinBytes(p)
        packet.setFwdID()
        packet.setBwdID()

        #print(p[TCP].flags, packet.getFINFlag(), packet.getSYNFlag(), packet.getPSHFlag(), packet.getACKFlag(),packet.getURGFlag() )

        if packet.getFwdID() in current_flows.keys():
            flow = current_flows[packet.getFwdID()]

            # check for timeout
            # for some reason they only do it if packet count > 1
            if (packet.getTimestamp() - flow.getFlowLastSeen()) > FlowTimeout:
                classify(flow.terminated(), source=source)
                del current_flows[packet.getFwdID()]
                flow = Flow(packet)
                current_flows[packet.getFwdID()] = flow

            # check for fin flag
            elif packet.getFINFlag() or packet.getRSTFlag():
                flow.new(packet, 'fwd')
                classify(flow.terminated(), source=source)
                del current_flows[packet.getFwdID()]
                del flow

            else:
                flow.new(packet, 'fwd')
                current_flows[packet.getFwdID()] = flow

        elif packet.getBwdID() in current_flows.keys():
            flow = current_flows[packet.getBwdID()]

            # check for timeout
            if (packet.getTimestamp() - flow.getFlowLastSeen()) > FlowTimeout:
                classify(flow.terminated(), source=source)
                del current_flows[packet.getBwdID()]
                del flow
                flow = Flow(packet)
                current_flows[packet.getFwdID()] = flow

            elif packet.getFINFlag() or packet.getRSTFlag():
                flow.new(packet, 'bwd')
                classify(flow.terminated(), source=source)
                del current_flows[packet.getBwdID()]
                del flow
            else:
                flow.new(packet, 'bwd')
                current_flows[packet.getBwdID()] = flow
        else:

            flow = Flow(packet)
            current_flows[packet.getFwdID()] = flow
            # current flows put id, (new) flow

    except AttributeError:
        # not IP or TCP
        return

    except Exception:
        packet_errors += 1
        traceback.print_exc()


def snif_and_detect():
    try:
        while not thread_stop_event.is_set():
            sniff(prn=newPacket, store=False, timeout=1, filter='ip and (tcp or udp)')
        for flow in list(current_flows.values()):
            classify(flow.terminated(), source='Live capture')
        current_flows.clear()
    except Exception as exc:
        capture_status['message'] = f'Capture unavailable: {exc}. Your OS may require packet-capture permissions.'
    finally:
        capture_status['running'] = False


monitor = Monitor()


@app.route('/recovered-ids')
def recovered_ids():
    return render_template('ids_dashboard.html')


@app.route('/original-source-dashboard')
def original_source_dashboard():
    return render_template('recovered.html')


@socketio.on('connect', namespace='/test')
def recovered_connect(auth=None):
    # Explicit capture controls avoid starting privileged capture merely by viewing.
    with state_lock:
        recent = flow_df.tail(10)
        ips = [{'SourceIP': ip, 'count': count} for ip, count in src_ip_dict.items()]
        for _, row in recent.iterrows():
            info = [str(x) if x is not None else '' for x in row.iloc[40:49].tolist()]
            emit('newresult', {'result': [int(row.FlowID)] + info + [str(row.Classification),
                float(row.Probability) if pd.notna(row.Probability) else 'Unavailable', str(row.Risk)], 'ips': ips})


@app.route('/api/ids')
def ids_status():
    with state_lock:
        return {'capture': dict(capture_status), 'classifier_ready': classifier is not None,
                'explanations_ready': all(x is not None for x in (classifier, ae_scaler, ae_model, explainer)),
                'model_errors': model_errors, 'flows': flow_count, 'active_flows': len(current_flows),
                'packet_errors': packet_errors, 'events': [{k:v for k,v in e.items() if k != 'row_json'} for e in ids_store.recent()], 'summary': ids_store.summary(),
                'classes': [str(x) for x in classifier.classes_] if classifier is not None else []}


@app.route('/api/ids/alerts/<int:event_id>', methods=['POST'])
def update_alert(event_id):
    body = request.get_json(silent=True) or {}
    try:
        changed = ids_store.update(event_id, body.get('status'))
    except ValueError as exc:
        return {'error': str(exc)}, 400
    return ({'message': 'Alert updated'} if changed else ({'error': 'Alert not found'}, 404))


@app.route('/api/pcap', methods=['POST'])
def analyze_pcap():
    if thread.is_alive():
        return {'error': 'Stop live packet capture before analyzing a file.'}, 409
    upload = request.files.get('file')
    if upload is None:
        return {'error': 'Choose a PCAP or PCAPNG file.'}, 400
    if not replay_lock.acquire(blocking=False):
        return {'error': 'A capture is already being analyzed.'}, 409
    initial, initial_errors = flow_count, packet_errors
    count = 0
    try:
        with NamedTemporaryFile(suffix='.pcap') as temporary:
            upload.save(temporary.name)
            with PcapReader(temporary.name) as packets:
                for packet in packets:
                    if count >= 25000:
                        break
                    newPacket(packet, source='Imported capture')
                    count += 1
            for flow in list(current_flows.values()):
                classify(flow.terminated(), source='Imported capture')
            current_flows.clear()
        return {'message': f'Analyzed {count} packets; {flow_count-initial} flows classified.',
                'packets': count, 'flows': flow_count-initial, 'packet_errors': packet_errors-initial_errors,
                'limit_reached': count >= 25000}
    except Exception as exc:
        current_flows.clear()
        return {'error': f'Could not analyze capture: {exc}'}, 400
    finally:
        replay_lock.release()


@app.route('/api/live')
def live():
    monitor.start()
    return monitor.snapshot()


@app.route('/api/monitor', methods=['POST'])
def monitor_control():
    action = (request.get_json(silent=True) or {}).get('action')
    if action not in ('pause', 'resume'):
        return {'error': 'action must be pause or resume'}, 400
    with monitor.lock:
        monitor.enabled = action == 'resume'
        # Resume rates from a fresh counter baseline.
        if monitor.enabled:
            monitor.previous = None
            monitor.previous_processes = {}
    monitor.start()
    return {'enabled': monitor.enabled}


@app.route('/api/reviews', methods=['GET', 'POST'])
def analyst_reviews():
    if request.method == 'GET':
        return {'reviews': monitor.reviews.all()}
    body = request.get_json(silent=True) or {}
    try:
        return monitor.save_review(body.get('connection_id'), body.get('disposition'), body.get('note', ''))
    except ValueError as exc:
        return {'error': str(exc)}, 400
    except LookupError as exc:
        return {'error': str(exc)}, 404


@app.route('/api/baseline', methods=['POST'])
def baseline_train():
    try:
        return monitor.train_baseline()
    except ValueError as exc:
        return {'error': str(exc)}, 409


@app.route('/api/export')
def export_connections():
    snapshot = monitor.snapshot()
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(['Process', 'PID', 'Local endpoint', 'Remote endpoint', 'Service', 'Scope', 'Assessment', 'Reasons', 'Observed at'])
    for r in snapshot['connections']:
        writer.writerow([r['process'], r['pid'], r['local'], r['remote'], r['service'], r['scope'],
                         r['assessment'], '; '.join(r['findings']), snapshot['updated']])
    return Response(stream.getvalue(), mimetype='text/csv', headers={
        'Content-Disposition': 'attachment; filename=network-connections.csv'})


@app.route('/monitor')
def index():
    return render_template('index.html', original_classifier_ready=classifier is not None, original_explanations_ready=all(x is not None for x in (ae_scaler, ae_model, explainer)))


@app.route('/')
def main_dashboard():
    return render_template('ids_dashboard.html')


@app.route('/api/status')
def status():
    return {'capture': capture_status, 'classifier_ready': classifier is not None,
            'explanations_ready': all(x is not None for x in (ae_scaler, ae_model, explainer)),
            'model_errors': model_errors, 'flow_count': flow_count}


@app.route('/api/flows')
def flows():
    with state_lock:
        records = json.loads(flow_df.tail(200).to_json(orient='records', date_format='iso'))
    return {'flows': records}


@app.route('/api/capture', methods=['POST'])
def capture():
    global thread
    action = (request.get_json(silent=True) or {}).get('action')
    with state_lock:
        if action == 'start' and not thread.is_alive():
            thread_stop_event.clear()
            capture_status.update(running=True, message='Capturing local IPv4 TCP/UDP traffic.')
            thread = Thread(target=snif_and_detect, daemon=True)
            thread.start()
        elif action == 'stop':
            thread_stop_event.set()
            capture_status['message'] = 'Stopping capture.' if thread.is_alive() else 'Capture is stopped.'
        elif action != 'start':
            return {'error': 'action must be start or stop'}, 400
    return capture_status


@app.route('/api/demo', methods=['POST'])
def demo():
    # Reserved documentation addresses; these records are synthetic, not captured traffic.
    with state_lock:
        if capture_status['running']:
            return {'error': 'Stop capture before loading sample records.'}, 409
        now = datetime.now()
        for i, port in enumerate((443, 53, 22)):
            features = [0.0] * 39
            features[0] = 100000 + i * 15000
            features[20] = 10 + i
            features[21] = 120 + i * 20
            classify(features + [f'192.0.2.{i+1}', 50000+i, '198.51.100.10', port,
                                'UDP' if port == 53 else 'TCP', now, now, 'SAMPLE DATA', None], source='Synthetic sample')
    return {'message': 'Added 3 synthetic sample flows. These are not live traffic.'}


@app.route('/flow-detail')
def flow_detail():
    flow_id = request.args.get('flow_id', default=-1, type=int)
    with state_lock:
        flow = flow_df.loc[flow_df.FlowID == flow_id].copy()
    if flow.empty:
        return 'Flow not found', 404
    explanation = None
    plot_div = None
    if all(x is not None for x in (classifier, ae_scaler, ae_model, explainer)):
        values = flow.iloc[0, 1:40].to_numpy(dtype=float)
        exp = explainer.explain_instance(values, classifier.predict_proba, num_features=6, top_labels=1)
        explanation = exp.as_html()
        transformed = ae_scaler.transform([values])
        err = ae_model(transformed, training=False).numpy()[0] - transformed[0]
        indices = np.argsort(np.abs(err))[-5:]
        plot_div = plotly.offline.plot({'data': [plotly.graph_objs.Bar(
            x=ae_features[indices].tolist(), y=err[indices].tolist())]},
            include_plotlyjs=True, output_type='div')
    return render_template('detail.html', flow_id=flow_id,
        table=flow.transpose().to_html(header=False), explanation=explanation, plot=plot_div)


if __name__ == '__main__':
    monitor.start()
    socketio.run(app, host='127.0.0.1', port=int(os.environ.get('PORT', '5050')),
                 debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
