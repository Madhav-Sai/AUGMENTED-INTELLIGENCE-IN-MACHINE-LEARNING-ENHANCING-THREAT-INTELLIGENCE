from app import app, socketio, monitor
import os

if __name__ == '__main__':
    monitor.start()
    socketio.run(app, host='127.0.0.1', port=int(os.environ.get('PORT', '5050')), debug=False, use_reloader=False, allow_unsafe_werkzeug=True)
