"""Python 3.10+. Generate Docker Compose files locally without a network connection."""

import argparse, ipaddress, re, secrets, json, os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def check(ok, why):
    if not ok:
        raise ValueError(why)


def host(value):
    value = value.strip().lower()
    check(
        len(value) < 245
        and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value),
        "Invalid site domain.",
    )
    return value


def generate(
    site,
    features,
    origin="",
    out=ROOT,
    game_origin="",
    game_port=25565,
    native_game=False,
    game_origins=None,
):
    site = host(site)
    check(not site.startswith("www."), "Enter the site domain without www.")
    check(
        features and set(features) <= set("afk minigame waf meeting sftp".split()),
        "Unknown service.",
    )
    check(
        not any(
            (out / x).exists() for x in ["compose.yaml", "Caddyfile", "panel.json", "services.env"]
        ),
        "This folder already contains a configuration. Use an empty folder for a new installation.",
    )
    if "waf" in features:
        ip = ipaddress.ip_address(origin)
        check(
            ip.version == 4 and ip.is_global and not ip.is_multicast,
            "Enter the public IPv4 address of the origin web server.",
        )
        if game_origins is None:
            game_origins = {}
        check(
            isinstance(game_origins, dict)
            and len(game_origins) <= 7
            and (game_origin or not game_origins),
            "Invalid game_origins.",
        )
        for alias in game_origins:
            check(
                alias != "main" and re.fullmatch("[a-z][a-z0-9_-]{0,31}", alias),
                "Invalid game server name.",
            )
        for address in [game_origin] + list(game_origins.values()) if game_origin else []:
            check(
                isinstance(address, str)
                and bool(re.fullmatch(r"[0-9.]+:[1-9][0-9]{0,4}", address)),
                "Use IPv4:port for game_origin.",
            )
            addr, port = address.split(":")
            game_ip = ipaddress.IPv4Address(addr)
            check(
                game_ip.is_global and not game_ip.is_multicast and 1024 <= int(port) <= 65535,
                "Use a public game IPv4 and an unprivileged port.",
            )
            check(type(game_port) == int and 1024 <= game_port <= 65535, "Invalid game_port.")
    services = {}
    volumes = {}
    routes = []
    private = {}
    panel = {}

    def svc(name, **values):
        services[name] = {
            "restart": "unless-stopped",
            "logging": {"options": {"max-size": "10m", "max-file": "3"}},
            **values,
        }

    def volume(name):
        volumes[name] = {}
        return name

    def key(name):
        private[name] = secrets.token_hex(32)
        return chr(36) + "{" + name + ":?services.env is required}"

    def add(sub, target, matcher="", custom=""):
        address = sub + "." + site
        if matcher:
            rule = (
                "    route {\n        @allowed path "
                + matcher
                + "\n        reverse_proxy @allowed "
                + target
                + "\n        respond 404\n    }"
            )
        else:
            rule = "    reverse_proxy " + target + custom
        routes.append(address + " {\n" + rule + "\n}")
        return "https://" + address

    if "minigame" in features:
        svc(
            "redis",
            image="redis:7-alpine",
            command=["redis-server", "--appendonly", "yes"],
            volumes=[volume("rooms") + ":/data"],
            healthcheck={
                "test": ["CMD", "redis-cli", "ping"],
                "interval": "10s",
                "timeout": "4s",
                "retries": 6,
            },
        )
        svc(
            "minigame",
            build="./minigame",
            depends_on={"redis": {"condition": "service_healthy"}},
            environment={
                "REDIS_URL": "redis://redis:6379",
                "PORT": "3000",
                "SITE_DOMAIN": site,
                "MASTER_KEY": key("GAME_MASTER"),
            },
        )
        panel["game"] = add("oyun", "minigame:3000", "/socket.io/* /v1/* /health")
    if "meeting" in features:
        api_id = "P2" + secrets.token_hex(10)
        media_key = key("LIVEKIT_SECRET")
        media_config = (
            "port: 7880\nrtc:\n  tcp_port: 7881\n  udp_port: 7882\n  use_external_ip: true\n"
        )
        svc(
            "livekit",
            image="livekit/livekit-server:v1.14.1",
            ports=["7881:7881/tcp", "7882:7882/udp"],
            environment={"LIVEKIT_CONFIG": media_config, "LIVEKIT_KEYS": api_id + ": " + media_key},
        )
        svc(
            "meeting",
            build="./meeting",
            depends_on=["livekit"],
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            environment={
                "SITE_DOMAIN": site,
                "MEETING_KEY": key("MEETING_KEY"),
                "LIVEKIT_INTERNAL_URL": "http://livekit:7880",
                "LIVEKIT_API_KEY": api_id,
                "LIVEKIT_API_SECRET": media_key,
            },
        )
        address = "rtc." + site
        routes.append(
            address
            + """ {
    route {
        @api path /health /v1/meetings/check /v1/meetings/token
        reverse_proxy @api meeting:3333
        @media path /rtc /rtc/*
        reverse_proxy @media livekit:7880
        respond 404
    }
}"""
        )
        panel["meeting"] = "https://" + address
        panel["meeting_key"] = private["MEETING_KEY"]
    if "afk" in features:
        svc(
            "afk",
            build="./afk",
            environment={
                "API_TOKEN": key("AFK_KEY"),
                "PANEL_ENABLED": "0",
                "VIEWER_ENABLED": "0",
                "DATA_DIR": "/data",
                "CORS_ORIGIN": "https://" + site,
                "PORT": "8787",
            },
            volumes=[volume("afkdata") + ":/data"],
        )
        panel["afk"] = add("afk", "afk:8787", "/api/* /ws /health")
        panel["afk_key"] = private["AFK_KEY"]
    if "waf" in features:
        token = key("WAF_KEY")
        svc(
            "waf-api",
            build="./waf-api",
            environment={
                "SITE_DOMAIN": site,
                "WAF_API_TOKEN": token,
                "WAF_INGEST_TOKEN": key("INGEST_KEY"),
                "EDGE_WEB": "1",
                "EDGE_GAME_PORT": str(game_port) if game_origin else "",
            },
            volumes=[volume("protection") + ":/data"],
        )
        if game_origin:
            control = key("GAME_CONTROL")
            services["waf-api"]["environment"]["GAME_CONTROL"] = control
            services["waf-api"]["environment"]["EDGE_TARGETS"] = ",".join(["main", *game_origins])
            if native_game:
                check(game_port != 18080, "Game port conflicts with the local management port.")
                services["waf-api"]["ports"] = ["127.0.0.1:18080:8080/tcp"]
            else:
                svc(
                    "game-waf",
                    build="./game-waf",
                    depends_on=["waf-api"],
                    ports=[str(game_port) + ":25565/tcp"],
                    environment={
                        "SITE_DOMAIN": site,
                        "GAME_ORIGIN": game_origin,
                        "GAME_ORIGINS": json.dumps(game_origins),
                        "WAF_API_BASE": "http://waf-api:8080",
                        "GAME_CONTROL": control,
                    },
                    read_only=True,
                    cap_drop=["ALL"],
                    security_opt=["no-new-privileges:true"],
                )
        panel["waf"] = add("waf", "waf-api:8080", "/domains /domains/* /stats /events /health")
        panel["waf_key"] = private["WAF_KEY"]
        svc(
            "waf",
            build="./waf",
            depends_on=["waf-api"],
            environment={
                "SITE_DOMAIN": site,
                "WAF_API_BASE": "http://waf-api:8080",
                "WAF_API_TOKEN": token,
                "WAF_INGEST_TOKEN": chr(36) + "{INGEST_KEY}",
                "WAF_ORIGIN": "https://" + str(ip),
            },
        )
        routes.append(
            site
            + ", www."
            + site
            + """ {
    reverse_proxy waf:2086 {
        header_up -CF-Connecting-IP
        header_up -CF-IPCountry
        header_up -X-Waf-Token
        header_up -X-Waf-Bypass
        header_up -Client-IP
        header_up -X-Forwarded-Host
        header_up X-Real-IP {remote_host}
    }
}"""
        )
    if "sftp" in features:
        password = key("SFTP_SETUP_PASSWORD")
        ids = {name: os.environ.get(name, "1000") for name in ("SFTP_UID", "SFTP_GID")}
        check(
            all(v.isascii() and v.isdigit() and 0 < int(v) < 2147483647 for v in ids.values()),
            "The PHP service account must own the shared SFTP folder.",
        )
        svc(
            "sftpgo",
            build={"context": "./sftp", "args": ids},
            ports=["2022:2022", "127.0.0.1:18089:8080"],
            networks=["sftp_net"],
            environment={
                "SFTPGO_DATA_PROVIDER__CREATE_DEFAULT_ADMIN": "true",
                "SFTPGO_DEFAULT_ADMIN_USERNAME": "p2-setup",
                "SFTPGO_DEFAULT_ADMIN_PASSWORD": password,
                "SFTPGO_HTTPD__BINDINGS__0__ADDRESS": "0.0.0.0",
                "SFTPGO_HTTPD__BINDINGS__0__PORT": "8080",
                "SFTPGO_HTTPD__BINDINGS__0__ENABLE_WEB_ADMIN": "false",
                "SFTPGO_HTTPD__BINDINGS__0__ENABLE_WEB_CLIENT": "false",
                "SFTPGO_HTTPD__BINDINGS__0__ENABLE_REST_API": "true",
                "SFTPGO_SFTPD__ENABLED_SSH_COMMANDS": " ",
                "SFTPGO_SFTPD__BINDINGS__0__PORT": "2022",
                "SFTPGO_DATA_PROVIDER__USERS_BASE_DIR": "",
            },
            volumes=[
                volume("sftp_state") + ":/var/lib/sftpgo",
                volume("sftp_data") + ":/srv/sftpgo",
                {
                    "type": "bind",
                    "source": chr(36) + "{SFTP_SHARE:?The shared SFTP folder is required}",
                    "target": "/srv/p2-work",
                    "bind": {"create_host_path": False},
                },
            ],
        )
        services["sftp-setup"] = {
            "image": "python:3.12-alpine",
            "profiles": ["tools"],
            "networks": ["sftp_net"],
            "command": ["python", "-B", "/configure.py"],
            "read_only": True,
            "security_opt": ["no-new-privileges:true"],
            "environment": {"SITE_DOMAIN": site, "ADMIN_PASSWORD": password},
            "volumes": ["./sftp/configure.py:/configure.py:ro", "./connection:/export"],
        }
    for name, port in [("minigame", 3000), ("afk", 8787), ("meeting", 3333)]:
        if name in services:
            services[name]["healthcheck"] = {
                "test": [
                    "CMD",
                    "node",
                    "-e",
                    f"fetch('http://127.0.0.1:{port}/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))",
                ],
                "interval": "6s",
                "timeout": "4s",
                "start_period": "15s",
                "retries": 12,
            }
    if "waf-api" in services:
        services["waf-api"]["healthcheck"] = {
            "test": [
                "CMD",
                "python",
                "-c",
                "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3)",
            ],
            "interval": "6s",
            "timeout": "5s",
            "start_period": "15s",
            "retries": 12,
        }
    if routes:
        svc(
            "edge",
            image="caddy:2-alpine",
            ports=["80:80", "443:443"],
            volumes=[
                "./Caddyfile:/etc/caddy/Caddyfile:ro",
                volume("tls") + ":/data",
                volume("caddyconfig") + ":/config",
            ],
        )
    compose = {
        "name": "zonely-" + site.replace(".", "-") + "-" + "-".join(sorted(features)),
        "services": services,
        "volumes": volumes,
    }
    if "sftp" in features:
        compose["networks"] = {"sftp_net": {}}
    output = {
        "Caddyfile": "\n\n".join(routes) + "\n",
        "compose.yaml": json.dumps(compose, indent=2),
        "services.env": "".join(k + "=" + v + "\n" for k, v in private.items()),
        "panel.json": json.dumps(panel, indent=2),
    }
    for name, value in output.items():
        with (out / name).open("x", encoding="utf8", newline="\n") as f:
            f.write(value)
    return list(services)


if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser()
    ap.add_argument("site")
    ap.add_argument(
        "--services",
        nargs="+",
        required=True,
        choices=["afk", "minigame", "waf", "meeting", "sftp"],
    )
    ap.add_argument("--plesk-ip", default="")
    args = ap.parse_args()
    try:
        print("Ready", ", ".join(generate(args.site, args.services, args.plesk_ip)))
        print(
            "Keep panel.json and services.env private. Run docker compose --env-file services.env up -d --build to start the services."
        )
    except (ValueError, OSError) as ex:
        ap.error(str(ex))
