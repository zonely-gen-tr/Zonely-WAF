import os
import json
import time
import re
import http.client
import threading
import secrets
import base64
import zlib
from collections import deque
from fastapi import FastAPI, Request, HTTPException

app = FastAPI()
SITE_DOMAIN = os.getenv("SITE_DOMAIN", "").strip().lower()

DATA_DIR = os.getenv("WAF_DATA_DIR", "/data")
SETTINGS_DIR = os.path.join(DATA_DIR, "settings")
STATS_DIR = os.path.join(DATA_DIR, "stats")
API_TOKEN = os.getenv("WAF_API_TOKEN", "")
INGEST_TOKEN = os.getenv("WAF_INGEST_TOKEN", "")

os.makedirs(SETTINGS_DIR, exist_ok=True)
os.makedirs(STATS_DIR, exist_ok=True)

DOMAIN_RE = re.compile(r"[^a-z0-9.-]")


def require_token(request: Request) -> None:
    token = request.headers.get("X-Waf-Token") or request.headers.get("X-Ingest-Token")
    if not API_TOKEN:
        raise HTTPException(status_code=503, detail="Configuration required")
    if token == API_TOKEN:
        return
    if (
        request.url.path == "/events"
        and request.method == "POST"
        and INGEST_TOKEN
        and token == INGEST_TOKEN
    ):
        return
    raise HTTPException(status_code=401, detail="Unauthorized")


def normalize_domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    value = DOMAIN_RE.sub("", value)
    if not value:
        raise HTTPException(status_code=400, detail="Domain is required")
    if SITE_DOMAIN and value != SITE_DOMAIN:
        raise HTTPException(status_code=403, detail="Site is not configured")
    return value


def read_json(path: str, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def write_json(path: str, data) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"), ensure_ascii=True)
    os.replace(tmp, path)


def default_edge():
    return {
        "layer7": {"rate": 20, "burst": 40},
        "game": {
            "enabled": False,
            "host": "play",
            "limit": 250,
            "per_ip": 4,
            "rate": 6,
            "proxy": False,
            "motd": "Server offline",
        },
    }


def check_edge(kind, incoming):
    defaults = default_edge()
    if (
        kind not in defaults
        or not isinstance(incoming, dict)
        or incoming.keys() != defaults[kind].keys()
    ):
        raise HTTPException(422, "Invalid fields")
    limits = {
        "rate": (1, 100 if kind == "game" else 5000),
        "burst": (1, 10000),
        "limit": (1, 5000),
        "per_ip": (1, 100),
    }
    for key, value in incoming.items():
        if type(value) is not type(defaults[kind][key]):
            raise HTTPException(422, "Invalid field type")
        if key in limits and not limits[key][0] <= value <= limits[key][1]:
            raise HTTPException(422, "Invalid limits")
    if kind == "game":
        if (
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", incoming["host"])
            or len(incoming["host"] + "." + SITE_DOMAIN) > 253
        ):
            raise HTTPException(422, "Invalid game host")
        if (
            not 1 <= len(incoming["motd"]) <= 120
            or not incoming["motd"].isprintable()
            or incoming["per_ip"] > incoming["limit"]
        ):
            raise HTTPException(422, "Invalid game settings")
    return incoming


last_game = None
game_samples = deque(maxlen=120)
game_lock = threading.RLock()
game_targets = os.environ.get("EDGE_TARGETS", "main").split(",")
game_file = os.path.join(DATA_DIR, "game-routes.json")
game_cache = None


def valid_icon(icon):
    prefix = "data:image/png;base64,"
    if not icon:
        return True
    if not icon.startswith(prefix) or len(icon) > 27330:
        return False
    try:
        raw = base64.b64decode(icon[len(prefix) :], validate=True)
        if len(raw) > 20480 or not raw.startswith(
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00@\x00\x00\x00@"
        ):
            return False
        i = 8
        data = False
        while i + 12 <= len(raw):
            end = i + 8 + int.from_bytes(raw[i : i + 4], "big")
            if end + 4 > len(raw) or zlib.crc32(raw[i + 4 : end]) != int.from_bytes(
                raw[end : end + 4], "big"
            ):
                return False
            tag = raw[i + 4 : i + 8]
            if tag == b"IDAT":
                data = True
            if tag == b"IEND":
                return data and end + 4 == len(raw) and end == i + 8
            if tag == b"IHDR" and i != 8:
                return False
            i = end + 4
    except ValueError:
        pass
    return False


def check_entries(items):
    if not isinstance(items, list) or not 1 <= len(items) <= 8:
        raise HTTPException(422, "Invalid route count")
    seen = set()
    sizes = {
        "subdomain": 63,
        "target": 32,
        "motd_line1": 100,
        "motd_line2": 100,
        "offline_message": 240,
        "motd_icon": 27330,
    }
    for entry in items:
        if (
            not isinstance(entry, dict)
            or entry.keys() != set(sizes) | {"override"}
            or type(entry["override"]) is not bool
        ):
            raise HTTPException(422, "Invalid route")
        for name, limit in sizes.items():
            value = entry[name]
            if (
                not isinstance(value, str)
                or len(value) > limit
                or not (
                    value.replace("\n", "") if name == "offline_message" else value
                ).isprintable()
            ):
                raise HTTPException(422, "Invalid text")
        host = entry["subdomain"]
        if (
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host)
            or len(host + "." + SITE_DOMAIN) > 253
            or host in seen
        ):
            raise HTTPException(422, "Invalid or duplicate subdomain")
        seen.add(host)
        if entry["target"] not in game_targets or not valid_icon(entry["motd_icon"]):
            raise HTTPException(422, "Invalid target or icon")
        if entry["override"] and not (entry["motd_line1"].strip() or entry["motd_line2"].strip()):
            raise HTTPException(422, "Missing MOTD")
    return items


def game_book(rule):
    global game_cache
    with game_lock:
        if game_cache is None:
            game_cache = read_json(
                game_file,
                {
                    "revision": "initial",
                    "entries": [
                        {
                            "subdomain": rule["host"],
                            "target": "main",
                            "motd_line1": rule["motd"],
                            "motd_line2": "",
                            "motd_icon": "",
                            "offline_message": "",
                            "override": False,
                        }
                    ],
                },
            )
        return game_cache


def record_game(count):
    minute = int(time.time() // 60) * 60
    with game_lock:
        if game_samples and game_samples[-1]["ts"] == minute:
            game_samples[-1]["online"] = max(game_samples[-1]["online"], count)
        else:
            game_samples.append({"ts": minute, "online": count})


def game_details(rule, revision):
    book = game_book(rule)
    with game_lock:
        series = [p.copy() for p in game_samples if p["ts"] > time.time() - 7200]
    data = {"targets": game_targets, "revision": book["revision"], "series": series}
    if revision != book["revision"]:
        data["entries"] = book["entries"]
    return data


@app.post("/internal/game-sync")
async def game_sync(request: Request):
    global last_game
    secret = os.getenv("GAME_CONTROL", "")
    if not secret or not secrets.compare_digest(
        request.headers.get("X-Game-Token", "").encode(), secret.encode()
    ):
        raise HTTPException(401, "Invalid game service")
    event = await request.json()
    if not isinstance(event, dict) or not SITE_DOMAIN or event.get("domain") != SITE_DOMAIN:
        raise HTTPException(403, "Invalid site")
    if any(type(event.get(key)) is not int or event[key] < 0 for key in ["online", "blocked"]):
        raise HTTPException(422, "Invalid counters")
    rule = get_config(SITE_DOMAIN)["edge"]["game"]
    book = game_book(rule)
    rule["revision"] = book["revision"]
    if event.get("revision") != book["revision"]:
        rule["entries"] = book["entries"]
    if event.get("ready") is True:
        last_game = (time.monotonic(), {"online": event["online"], "blocked": event["blocked"]})
        record_game(event["online"])
    return rule


def probe(kind):
    if kind == "game":
        state = last_game
        return (
            state[1]
            if state and os.getenv("EDGE_GAME_PORT") and time.monotonic() - state[0] < 8
            else None
        )
    if os.getenv("EDGE_WEB") != "1":
        return None
    conn = http.client.HTTPConnection("waf", 2086, timeout=0.65)
    try:
        conn.request("GET", "/__waf_health")
        response = conn.getresponse()
        if response.status != 200:
            return None
        payload = json.loads(response.read(2048))
        if payload.get("domain") != SITE_DOMAIN or payload.get("service") != "layer7":
            return None
        return payload
    except (OSError, ValueError, http.client.HTTPException, AttributeError):
        return None
    finally:
        conn.close()


settings_lock = threading.RLock()


def get_config(domain):
    return merge_settings(read_json(settings_path(domain), {}))


def default_settings():
    return {
        "loading": {
            "enabled": True,
            "title": "Security check in progress",
            "message": "We are analyzing the traffic and you will be redirected shortly.",
            "subtitle": "This should only take a moment.",
            "logo_url": "",
            "bg_color": "#ffffff",
            "text_color": "#0b1220",
            "accent_color": "#1b66ff",
            "show_spinner": True,
        },
        "protections": {
            "l7_ddos": True,
            "bot_filter": True,
            "rate_limit": True,
            "js_challenge": True,
        },
        "routing": {"proxy_port": ""},
        "notifications": {"discord_webhook": "", "discord_interval": "120"},
    }


def merge_settings(incoming):
    base = default_settings()
    if isinstance(incoming, dict):
        for key in ("loading", "protections", "routing", "notifications"):
            if isinstance(incoming.get(key), dict):
                base[key].update(
                    {name: incoming[key][name] for name in base[key] if name in incoming[key]}
                )
    notifications = base["notifications"]
    url = notifications["discord_webhook"]
    if not isinstance(url, str) or (
        url
        and not re.fullmatch(
            r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,22}/[A-Za-z0-9._-]{20,230}",
            url,
        )
    ):
        notifications["discord_webhook"] = ""
    interval = str(notifications["discord_interval"])
    notifications["discord_interval"] = (
        str(min(3600, max(30, int(interval)))) if re.fullmatch("[0-9]{1,4}", interval) else "120"
    )
    base["edge"] = default_edge()
    if isinstance(incoming, dict) and isinstance(incoming.get("edge"), dict):
        for kind in base["edge"]:
            if kind in incoming["edge"]:
                base["edge"][kind] = check_edge(kind, incoming["edge"][kind])
    return base


def settings_path(domain: str) -> str:
    return os.path.join(SETTINGS_DIR, f"{domain}.json")


def stats_path(domain: str) -> str:
    return os.path.join(STATS_DIR, f"{domain}.json")


def read_stats(domain: str):
    base = {"buckets": {}, "blocked_total": 0, "blocked_breakdown": {}, "country_counts": {}}
    return read_json(stats_path(domain), base)


def update_stats(domain: str, action: str, reason: str, country: str, ts: int):
    now = int(ts or time.time())
    bucket = now - (now % 3600)
    stats = read_stats(domain)
    buckets = stats.get("buckets", {})
    entry = buckets.get(str(bucket), {"allowed": 0, "blocked": 0})
    if action == "blocked":
        entry["blocked"] += 1
        stats["blocked_total"] = int(stats.get("blocked_total", 0)) + 1
        reason = reason or "other"
        breakdown = stats.get("blocked_breakdown", {})
        breakdown[reason] = int(breakdown.get(reason, 0)) + 1
        stats["blocked_breakdown"] = breakdown
    else:
        entry["allowed"] += 1
    buckets[str(bucket)] = entry
    cutoff = now - (24 * 3600)
    for k in list(buckets.keys()):
        if int(k) < cutoff:
            buckets.pop(k, None)
    stats["buckets"] = buckets
    if country:
        countries = stats.get("country_counts", {})
        countries[country] = int(countries.get(country, 0)) + 1
        stats["country_counts"] = countries
    write_json(stats_path(domain), stats)


def list_domains():
    domains = set()
    for folder in (SETTINGS_DIR, STATS_DIR):
        if os.path.isdir(folder):
            for name in os.listdir(folder):
                if name.endswith(".json"):
                    domains.add(name[:-5])
    return sorted(domains)


def aggregate_stats(domains):
    if not domains:
        return [], [], 0, []
    stats_list = [read_stats(d) for d in domains]
    now = int(time.time())
    series = []
    base_hour = now - (now % 3600)
    for i in range(23, -1, -1):
        bucket = base_hour - (i * 3600)
        allowed = 0
        blocked = 0
        for s in stats_list:
            entry = s.get("buckets", {}).get(str(bucket))
            if entry:
                allowed += int(entry.get("allowed", 0))
                blocked += int(entry.get("blocked", 0))
        label = time.strftime("%H:00", time.localtime(bucket))
        series.append({"label": label, "allowed": allowed, "blocked": blocked})
    breakdown = {}
    total_blocked = 0
    top_domains = []
    for d, s in zip(domains, stats_list):
        domain_allowed = 0
        domain_blocked = 0
        for entry in s.get("buckets", {}).values():
            domain_allowed += int(entry.get("allowed", 0))
            domain_blocked += int(entry.get("blocked", 0))
        total_blocked += int(s.get("blocked_total", 0))
        for k, v in s.get("blocked_breakdown", {}).items():
            breakdown[k] = breakdown.get(k, 0) + int(v)
        country = "-"
        country_counts = s.get("country_counts", {})
        if country_counts:
            country = max(country_counts.items(), key=lambda x: x[1])[0]
        top_domains.append(
            {"domain": d, "country": country, "allowed": domain_allowed, "blocked": domain_blocked}
        )
    breakdown_list = [
        {"label": k, "count": v}
        for k, v in sorted(breakdown.items(), key=lambda x: x[1], reverse=True)
    ]
    top_domains = sorted(top_domains, key=lambda x: x["allowed"] + x["blocked"], reverse=True)[:5]
    return series, breakdown_list, total_blocked, top_domains


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/domains")
def domains(request: Request):
    require_token(request)
    items = [SITE_DOMAIN] if SITE_DOMAIN else list_domains()
    return {
        "status": "success",
        "domains": items,
        "default": items[0] if items else "",
        "service": "zonely-edge-v1",
        "web_ready": bool(probe("layer7")),
    }


@app.get("/domains/{domain}/edge")
def get_edge(domain: str, request: Request):
    require_token(request)
    domain = normalize_domain(domain)
    web = probe("layer7")
    game = probe("game")
    config = get_config(domain)
    rule = config["edge"]["game"]
    return {
        "status": "success",
        "service": "zonely-edge-v1",
        "domain": domain,
        "layer7": bool(web),
        "game": bool(game),
        "game_port": int(os.getenv("EDGE_GAME_PORT") or "0"),
        "online": int((game or {}).get("online", 0)),
        "blocked": int((game or {}).get("blocked", 0)),
        "settings": {
            "layer7": {"enabled": config["protections"]["l7_ddos"] is True},
            "game": {key: rule[key] for key in ("enabled", "proxy", "host")},
        },
        "routes": game_details(rule, request.query_params.get("revision")) if game else None,
    }


@app.post("/domains/{domain}/game-routes")
def save_game_routes(domain: str, request: Request, body: dict):
    global game_cache
    require_token(request)
    domain = normalize_domain(domain)
    if not probe("game"):
        raise HTTPException(503, "Game service not ready")
    entries = check_entries(body.get("entries"))
    with game_lock:
        current = game_book(get_config(domain)["edge"]["game"])
        if body.get("revision") != current["revision"]:
            raise HTTPException(409, "Routes changed")
        updated = {"revision": secrets.token_hex(12), "entries": entries}
        write_json(game_file, updated)
        game_cache = updated
    return {
        "status": "success",
        "service": "zonely-edge-v1",
        "domain": domain,
        "revision": updated["revision"],
    }


@app.post("/domains/{domain}/edge")
def save_edge(domain: str, request: Request, body: dict):
    require_token(request)
    domain = normalize_domain(domain)
    kind = body.get("kind")
    if kind not in ("game", "layer7"):
        raise HTTPException(422, "Invalid component")
    value = body.get("value")
    choices = ("enabled", "proxy") if kind == "game" else ("enabled",)
    if (
        not isinstance(value, dict)
        or len(value) != 1
        or any(k not in choices or type(v) is not bool for k, v in value.items())
    ):
        raise HTTPException(422, "Invalid switch")
    if not probe(kind):
        raise HTTPException(503, "Component not ready")
    with settings_lock:
        settings = get_config(domain)
        if kind == "layer7":
            settings["protections"]["l7_ddos"] = value["enabled"]
        else:
            settings["edge"]["game"].update(value)
        write_json(settings_path(domain), settings)
    return {
        "status": "success",
        "service": "zonely-edge-v1",
        "domain": domain,
        "kind": kind,
        "value": value,
    }


@app.get("/domains/{domain}/settings")
def get_settings(domain: str, request: Request):
    require_token(request)
    domain = normalize_domain(domain)
    settings = get_config(domain)
    return {"status": "success", "settings": settings}


@app.post("/domains/{domain}/settings")
async def save_settings(domain: str, request: Request):
    require_token(request)
    domain = normalize_domain(domain)
    payload = await request.json()
    settings = payload.get("settings") if isinstance(payload, dict) else None
    if settings is None and isinstance(payload, dict):
        settings = payload
    if not isinstance(settings, dict):
        raise HTTPException(status_code=400, detail="Settings payload is invalid")
    settings.pop("edge", None)
    with settings_lock:
        settings = merge_settings(settings)
        old = get_config(domain)
        settings["edge"] = old["edge"]
        settings["protections"]["l7_ddos"] = old["protections"]["l7_ddos"]
        write_json(settings_path(domain), settings)
    return {"status": "success", "domain": domain}


@app.post("/events")
async def events(request: Request):
    require_token(request)
    payload = await request.json()
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid payload")
    domain = normalize_domain(payload.get("domain", ""))
    action = payload.get("action", "allowed")
    if action not in ("allowed", "blocked"):
        raise HTTPException(status_code=400, detail="Invalid action")
    reason = payload.get("reason", "")
    country = (payload.get("country") or "")[:8]
    ts = int(payload.get("ts") or time.time())
    update_stats(domain, action, reason, country, ts)
    return {"status": "success"}


@app.get("/stats")
def stats(request: Request, domains: str = "", include_country_counts: bool = False):
    require_token(request)
    domain_list = []
    if domains:
        for item in domains.split(","):
            item = item.strip()
            if item:
                domain_list.append(normalize_domain(item))
    if not domain_list:
        domain_list = list_domains()
    series, breakdown, total_blocked, top_domains = aggregate_stats(domain_list)
    payload = {
        "status": "success",
        "timeseries": series,
        "blocked_breakdown": breakdown,
        "blocked_total": total_blocked,
        "top_domains": top_domains,
    }
    if include_country_counts and domains and len(domain_list) == 1:
        counts = read_stats(domain_list[0]).get("country_counts", {})
        if isinstance(counts, dict):
            payload["country_counts"] = {
                code: count
                for code, count in counts.items()
                if re.fullmatch(r"[A-Z]{2}", code) and type(count) is int and count > 0
            }
    return payload
