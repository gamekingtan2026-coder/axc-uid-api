# AXC CORPORATION — UID Management API
# Run this on your Reviactyl server
# Developers: Anmol + Arpit

from flask import Flask, request, jsonify
import json, time, os, hashlib
from pathlib import Path
from datetime import datetime

app = Flask(__name__)
BASE_DIR = Path(__file__).parent

# ── CONFIG ──────────────────────────────────────────────────────────
API_KEY   = os.environ.get("API_KEY", "AXC-SECRET-2024")   # change this
DATA_FILE = BASE_DIR / "uids.json"

# ── HELPERS ─────────────────────────────────────────────────────────
def load_data():
    if DATA_FILE.exists():
        try:
            return json.loads(DATA_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"uids": {}, "blacklist": []}

def save_data(data):
    DATA_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")

def auth(req):
    key = req.headers.get("X-API-Key") or req.args.get("key")
    return key == API_KEY

# ── ROUTES ──────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
def index():
    data = load_data()
    now  = int(time.time())
    active = [u for u, v in data["uids"].items()
              if isinstance(v, dict) and v.get("expiry", 0) > now]
    return jsonify({
        "status":    "AXC UID API running",
        "total_uids": len(data["uids"]),
        "active_uids": len(active),
        "blacklisted": len(data.get("blacklist", [])),
    })

@app.route("/raw/uid", methods=["GET"])
def raw_uid():
    """Plain text list of active UIDs — compatible with UID_SERVERS format."""
    data = load_data()
    now  = int(time.time())
    lines = []
    for uid, val in data["uids"].items():
        if isinstance(val, dict):
            if val.get("expiry", 0) > now:
                lines.append(uid)
        else:
            lines.append(uid)
    return "\n".join(lines), 200, {"Content-Type": "text/plain"}

@app.route("/check/<uid>", methods=["GET"])
def check_uid(uid):
    """Check if a UID is whitelisted and not blacklisted."""
    data = load_data()
    now  = int(time.time())
    if uid in data.get("blacklist", []):
        return jsonify({"uid": uid, "allowed": False, "reason": "blacklisted"})
    val = data["uids"].get(uid)
    if val is None:
        return jsonify({"uid": uid, "allowed": False, "reason": "not found"})
    if isinstance(val, dict):
        expiry = val.get("expiry", 0)
        if expiry > 0 and now > expiry:
            return jsonify({"uid": uid, "allowed": False, "reason": "expired",
                            "expired_at": datetime.fromtimestamp(expiry).strftime("%Y-%m-%d %H:%M:%S")})
        return jsonify({"uid": uid, "allowed": True, "name": val.get("name",""),
                        "region": val.get("region","GLOBAL"),
                        "expires": datetime.fromtimestamp(expiry).strftime("%Y-%m-%d") if expiry else "never"})
    return jsonify({"uid": uid, "allowed": True})

@app.route("/add", methods=["POST"])
def add_uid():
    """Add a UID. Body: {uid, days, name, region}"""
    if not auth(request):
        return jsonify({"error": "unauthorized"}), 401
    body   = request.get_json(force=True) or {}
    uid    = str(body.get("uid","")).strip()
    days   = int(body.get("days", 30))
    name   = body.get("name","")
    region = body.get("region","GLOBAL")
    if not uid or not uid.isdigit():
        return jsonify({"error": "invalid uid"}), 400
    data   = load_data()
    expiry = int(time.time()) + days * 86400
    data["uids"][uid] = {"expiry": expiry, "name": name, "region": region,
                         "added": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    save_data(data)
    return jsonify({"success": True, "uid": uid, "days": days,
                    "expires": datetime.fromtimestamp(expiry).strftime("%Y-%m-%d")})

@app.route("/remove", methods=["POST"])
def remove_uid():
    """Remove a UID from whitelist."""
    if not auth(request):
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(force=True) or {}
    uid  = str(body.get("uid","")).strip()
    data = load_data()
    if uid in data["uids"]:
        del data["uids"][uid]
        save_data(data)
        return jsonify({"success": True, "uid": uid, "action": "removed"})
    return jsonify({"error": "uid not found"}), 404

@app.route("/blacklist/add", methods=["POST"])
def blacklist_add():
    """Add UID to blacklist."""
    if not auth(request):
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(force=True) or {}
    uid  = str(body.get("uid","")).strip()
    data = load_data()
    if uid not in data.get("blacklist",[]):
        data.setdefault("blacklist",[]).append(uid)
        save_data(data)
    return jsonify({"success": True, "uid": uid, "action": "blacklisted"})

@app.route("/blacklist/remove", methods=["POST"])
def blacklist_remove():
    """Remove UID from blacklist."""
    if not auth(request):
        return jsonify({"error": "unauthorized"}), 401
    body = request.get_json(force=True) or {}
    uid  = str(body.get("uid","")).strip()
    data = load_data()
    bl   = data.get("blacklist",[])
    if uid in bl:
        bl.remove(uid)
        data["blacklist"] = bl
        save_data(data)
        return jsonify({"success": True, "uid": uid, "action": "unblacklisted"})
    return jsonify({"error": "uid not in blacklist"}), 404

@app.route("/list", methods=["GET"])
def list_uids():
    """List all UIDs with status."""
    if not auth(request):
        return jsonify({"error": "unauthorized"}), 401
    data = load_data()
    now  = int(time.time())
    result = []
    for uid, val in data["uids"].items():
        blacklisted = uid in data.get("blacklist",[])
        if isinstance(val, dict):
            expiry  = val.get("expiry", 0)
            active  = expiry == 0 or now < expiry
            result.append({
                "uid":         uid,
                "name":        val.get("name",""),
                "region":      val.get("region","GLOBAL"),
                "active":      active and not blacklisted,
                "blacklisted": blacklisted,
                "expires":     datetime.fromtimestamp(expiry).strftime("%Y-%m-%d") if expiry else "never",
                "added":       val.get("added",""),
            })
        else:
            result.append({"uid": uid, "active": not blacklisted, "blacklisted": blacklisted})
    return jsonify({"total": len(result), "uids": result})

@app.route("/stats", methods=["GET"])
def stats():
    data = load_data()
    now  = int(time.time())
    active   = sum(1 for v in data["uids"].values() if not isinstance(v,dict) or v.get("expiry",0)==0 or v.get("expiry",0)>now)
    expired  = len(data["uids"]) - active
    return jsonify({
        "total":      len(data["uids"]),
        "active":     active,
        "expired":    expired,
        "blacklisted":len(data.get("blacklist",[])),
        "timestamp":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print(f"\n{'='*50}")
    print(f" AXC CORPORATION — UID Management API")
    print(f" Port    : {port}")
    print(f" API Key : {API_KEY}")
    print(f"{'='*50}\n")
    app.run(host="0.0.0.0", port=port, debug=False)
