from flask import Flask, request, render_template, redirect, url_for, flash, Response, jsonify, session
from datetime import datetime, timedelta, timezone
from functools import wraps
import os, time, random, re, threading

try:
    import geoip2.database
    GEOIP_AVAILABLE = True
except ImportError:
    GEOIP_AVAILABLE = False

try:
    import requests as http
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "supersecretkey")

ADMIN_PREFIX = os.environ.get("ADMIN_PREFIX", "changeme")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(BASE_DIR, "logs", "attacks.log")
GEOIP_DB = os.path.join(BASE_DIR, "geoip", "GeoLite2-City.mmdb")
os.makedirs(os.path.join(BASE_DIR, "logs"), exist_ok=True)

BOT_SIGNALS = ["curl", "python", "wget", "scanner", "bot", "scrapper", "go-http-client"]

VALID_CREDENTIALS = {
    "admin": os.environ.get("ADMIN_PASSWORD", "admin123")
}

IST = timezone(timedelta(hours=5, minutes=30))

# --- Auth ---

def _check_auth(username, password):
    return username == "admin" and password == os.environ.get("ADMIN_PASSWORD", "CHANGE_ME")

def _deny():
    return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="Admin"'})

def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.authorization
        if not auth or not _check_auth(auth.username, auth.password):
            return _deny()
        return f(*args, **kwargs)
    return decorated

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            flash("Please sign in first.", "error")
            return redirect(url_for("index"))
        return f(*args, **kwargs)
    return decorated

# --- Real IP ---

def get_real_ip():
    ip = request.headers.get("CF-Connecting-IP") or \
         request.headers.get("X-Forwarded-For") or \
         request.remote_addr
    if ip and "," in ip:
        ip = ip.split(",")[0].strip()
    return ip

# --- Geolocation ---

def get_location(ip):
    if GEOIP_AVAILABLE and os.path.exists(GEOIP_DB):
        try:
            with geoip2.database.Reader(GEOIP_DB) as reader:
                r = reader.city(ip)
                country = r.country.name or "Unknown"
                city = r.city.name or "Unknown"
                lat = r.location.latitude
                lon = r.location.longitude
                if country != "Unknown" or city != "Unknown":
                    return country, city, lat, lon
        except Exception:
            pass

    if REQUESTS_AVAILABLE:
        try:
            resp = http.get(f"http://ip-api.com/json/{ip}", timeout=3)
            data = resp.json()
            if data.get("status") == "success":
                return (
                    data.get("country", "Unknown"),
                    data.get("city", "Unknown"),
                    data.get("lat"),
                    data.get("lon"),
                )
        except Exception:
            pass

    return "Unknown", "Unknown", None, None

# --- Risk Score ---

def calculate_risk(username, password, ua, ip):
    score = 0
    reasons = []

    if any(sig in ua.lower() for sig in BOT_SIGNALS):
        score += 30
        reasons.append("bot-ua")

    if not username or not password:
        score += 20
        reasons.append("empty-cred")

    if password and len(password) < 6:
        score += 10
        reasons.append("weak-pass")

    common = ["123456", "password", "admin", "qwerty", "111111", "letmein"]
    if password and password.lower() in common:
        score += 15
        reasons.append("common-pass")

    if username and "@" in username:
        score += 5
        reasons.append("email-user")

    if ip and ip.startswith(("10.", "192.168.", "127.", "172.")):
        score += 5
        reasons.append("private-ip")

    level = "LOW"
    if score >= 50:
        level = "CRITICAL"
    elif score >= 30:
        level = "HIGH"
    elif score >= 15:
        level = "MEDIUM"

    return score, level, ",".join(reasons) if reasons else "none"

# --- Log parsing ---

_LOG_RE = re.compile(
    r"\[(?P<ts>[^\]]+)\] IP: (?P<ip>[\d.a-fA-F:]+) \| "
    r"Username: (?P<user>.*?) \| Password: (?P<pw>.*?) \| "
    r"Country: (?P<country>.*?) \| City: (?P<city>.*?) \| "
    r"Lat: (?P<lat>.*?) \| Lon: (?P<lon>.*?) \| "
    r"GPS_Lat: (?P<gps_lat>.*?) \| GPS_Lon: (?P<gps_lon>.*?) \| GPS_Acc: (?P<gps_acc>.*?) \| "
    r"Loc_Source: (?P<loc_src>.*?) \| "
    r"UA: (?P<ua>.*?) \| Bot: (?P<bot>True|False) \| "
    r"Risk: (?P<risk>\d+) \| Level: (?P<level>\w+) \| "
    r"Reasons: (?P<reasons>.*?) \| Fingerprint: (?P<fp>.*?) \| "
    r"Success: (?P<success>True|False) \| Path: (?P<path>.*)"
)

def parse_logs():
    entries = []
    try:
        with open(LOG_PATH, "r") as f:
            for line in f:
                line = line.strip()
                m = _LOG_RE.match(line)
                if not m:
                    continue
                d = m.groupdict()
                entries.append({
                    "timestamp": d["ts"],
                    "ip": d["ip"],
                    "username": d["user"],
                    "password": d["pw"],
                    "country": d["country"],
                    "city": d["city"],
                    "lat": d["lat"],
                    "lon": d["lon"],
                    "gps_lat": d["gps_lat"],
                    "gps_lon": d["gps_lon"],
                    "gps_acc": d["gps_acc"],
                    "loc_src": d["loc_src"],
                    "ua": d["ua"],
                    "is_bot": d["bot"] == "True",
                    "risk": int(d["risk"]),
                    "level": d["level"],
                    "reasons": d["reasons"],
                    "fingerprint": d["fp"],
                    "success": d["success"] == "True",
                    "path": d["path"],
                })
    except FileNotFoundError:
        pass
    return entries

def write_log(ip, username, password, country, city, lat, lon, gps_lat, gps_lon, gps_acc, loc_src, ua, is_bot, risk, level, reasons, fp, success, path):
    timestamp = datetime.now(IST).strftime("%Y-%m-%d %H:%M:%S IST")
    log_entry = (
        f"[{timestamp}] IP: {ip} | Username: {username} | Password: {password} | "
        f"Country: {country} | City: {city} | Lat: {lat} | Lon: {lon} | "
        f"GPS_Lat: {gps_lat} | GPS_Lon: {gps_lon} | GPS_Acc: {gps_acc} | "
        f"Loc_Source: {loc_src} | "
        f"UA: {ua} | Bot: {is_bot} | Risk: {risk} | Level: {level} | "
        f"Reasons: {reasons} | Fingerprint: {fp} | Success: {success} | Path: {path}\n"
    )
    with open(LOG_PATH, "a") as f:
        f.write(log_entry)
    print(f"ATTACK: {ip} | {country}/{city} | GPS={gps_lat},{gps_lon} ({gps_acc}) | {username} | Success={success} | Risk={risk} {level}")

# --- Routes ---

@app.route("/")
def index():
    return render_template("login.html")

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    fp = request.form.get("fingerprint", "{}")
    gps_lat = request.form.get("gps_lat", "")
    gps_lon = request.form.get("gps_lon", "")
    gps_acc = request.form.get("gps_accuracy", "")
    ip = get_real_ip()
    ua = request.headers.get("User-Agent", "")

    login_success = (
        username in VALID_CREDENTIALS
        and VALID_CREDENTIALS[username] == password
    )

    is_bot = not username or not password
    if not is_bot and ua:
        is_bot = any(sig in ua.lower() for sig in BOT_SIGNALS)

    country, city, lat, lon = get_location(ip)

    # Location source: GPS agar mila, warna IP
    if gps_lat and gps_lon:
        loc_src = "GPS"
    else:
        loc_src = "IP"

    risk, level, reasons = calculate_risk(username, password, ua, ip)
    write_log(ip, username, password, country, city, lat, lon,
              gps_lat, gps_lon, gps_acc, loc_src,
              ua, is_bot, risk, level, reasons, fp, login_success, "/login")

    time.sleep(random.uniform(0.8, 1.5))

    if login_success:
        session["logged_in"] = True
        session["username"] = username
        return redirect(url_for("bank_dashboard"))
    else:
        flash("Invalid username or password. Please try again.", "error")
        return redirect(url_for("index"))

@app.route("/bank-dashboard")
@login_required
def bank_dashboard():
    return render_template("bank_dashboard.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Signed out.", "success")
    return redirect(url_for("index"))

# --- Admin SOC Dashboard ---

@app.route(f"/admin-{ADMIN_PREFIX}/dashboard")
@requires_auth
def dashboard():
    entries = parse_logs()
    total = len(entries)
    unique_ips = len(set(e["ip"] for e in entries))
    bot_count = sum(1 for e in entries if e["is_bot"])
    human_count = total - bot_count
    critical = sum(1 for e in entries if e["level"] == "CRITICAL")
    high = sum(1 for e in entries if e["level"] == "HIGH")
    success_count = sum(1 for e in entries if e["success"])
    fail_count = total - success_count

    ip_counts = {}
    for e in entries:
        ip_counts[e["ip"]] = ip_counts.get(e["ip"], 0) + 1
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    today = datetime.now(IST).date()
    timeline = {(today - timedelta(days=i)).strftime("%Y-%m-%d"): 0 for i in range(6, -1, -1)}
    for e in entries:
        day = e["timestamp"][:10]
        if day in timeline:
            timeline[day] += 1

    return render_template(
        "dashboard.html",
        total=total,
        unique_ips=unique_ips,
        bot_count=bot_count,
        human_count=human_count,
        critical=critical,
        high=high,
        success_count=success_count,
        fail_count=fail_count,
        top_ips=top_ips,
        recent=list(reversed(entries[-20:])),
        timeline_labels=list(timeline.keys()),
        timeline_data=list(timeline.values()),
        entries=entries,
    )

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
