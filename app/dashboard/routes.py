from flask import Flask, render_template, jsonify, request, redirect, url_for
from app.database.db import DatabaseManager
from app.response.firewall import FirewallController

app = Flask(__name__, template_folder='../../templates', static_folder='../../static')
db = DatabaseManager()
firewall = FirewallController()


@app.route('/')
def index():
    stats = db.get_latest_stats()
    recent_alerts = db.get_recent_alerts(limit=5)
    blocked_count = len(db.get_blocked_ips())
    return render_template('index.html', stats=stats, alerts=recent_alerts, blocked_count=blocked_count)


@app.route('/alerts')
def alerts():
    all_alerts = db.get_recent_alerts(limit=100)
    return render_template('alerts.html', alerts=all_alerts)


@app.route('/blocked')
def blocked():
    blocked_ips = db.get_blocked_ips()
    return render_template('blocked.html', blocked_ips=blocked_ips)


@app.route('/traffic')
def traffic():
    protocol_counts = db.get_protocol_counts()
    threat_counts   = db.get_threat_counts()
    traffic_history = db.get_traffic_history(limit=10)
    return render_template(
        'traffic.html',
        protocol_counts=protocol_counts,
        threat_counts=threat_counts,
        traffic_history=traffic_history
    )


@app.route('/api/live-stats')
def live_stats():
    stats = db.get_latest_stats()
    stats['blocked_count'] = len(db.get_blocked_ips())
    return jsonify(stats)


@app.route('/api/unblock/<ip>', methods=['POST'])
def unblock_ip(ip: str):
    firewall.unblock_ip(ip)
    db.remove_blocked_ip(ip)
    return redirect(url_for('blocked'))
