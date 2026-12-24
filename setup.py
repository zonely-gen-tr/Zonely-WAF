import os
import json
import re
from pathlib import Path
from prepare import generate, host


def setup_text(label):
    try:
        return input(label).strip()
    except EOFError:
        raise ValueError(
            "Enter the settings in setup.json or run setup in an interactive terminal."
        ) from None


def installation(root):
    spec = json.loads((root / "setup.json").read_text("utf-8-sig"))
    if not isinstance(spec, dict):
        raise ValueError("Expected a JSON object in setup.json.")
    features = spec.get("services")
    if (
        not isinstance(features, list)
        or not features
        or not all(isinstance(item, str) for item in features)
        or not set(features) <= set("minigame meeting afk waf sftp".split())
    ):
        raise ValueError("Invalid service selection.")
    if "format" not in spec and spec.get("site"):
        return spec
    if len(features) != 1 or spec.get("format") != 2:
        raise ValueError("Invalid setup configuration.")
    if not isinstance(spec.get("site", ""), str) or not isinstance(spec.get("origin", ""), str):
        raise ValueError("Check the site and origin fields in setup.json.")
    site = spec.get("site", "").strip()
    origin = spec.get("origin", "").strip() if "waf" in features else ""
    game = {}
    if spec.get("game_origins") and not spec.get("game_origin"):
        raise ValueError("Set game_origin before adding named game servers.")
    if "waf" in features and spec.get("game_origin"):
        game = {"game_origin": spec["game_origin"], "game_port": spec.get("game_port", 25565)}
        if spec.get("game_origins"):
            game["game_origins"] = spec["game_origins"]
    stamp = root / ".installed.json"
    if stamp.exists():
        previous = json.loads(stamp.read_text("utf8"))
        if game and any(previous.get(k) != v for k, v in game.items()):
            raise ValueError(
                "Game gateway settings differ from this installation. Use a fresh setup folder."
            )
        if features != previous.get("services"):
            raise ValueError("This folder already contains a different service.")
        if (site and host(site) != previous.get("site")) or (
            origin and origin != previous.get("origin")
        ):
            raise ValueError(
                "These settings do not match the installed site. No files were changed."
            )
        return previous
    site = site or os.environ.get("ZONELY_SITE", "").strip() or setup_text("Site domain: ")
    if "waf" in features:
        origin = (
            origin
            or os.environ.get("ZONELY_WAF_ORIGIN", "").strip()
            or setup_text("Public IPv4 address of the origin web server: ")
        )
    return {"site": host(site), "services": features, "origin": origin, **game}


def prepare(root):
    spec = installation(root)
    site = host(spec["site"])
    features = spec["services"]
    if "sftp" in features:
        v = os.environ.get("SFTP_SHARE", "").replace("\\", "/").rstrip("/")
        if not re.fullmatch(r"(?:[a-zA-Z]:)?/[^:\x00-\x1f]+/sftp", v) or ".." in v.split("/"):
            raise ValueError(
                "Enter the absolute path to the shared SFTP folder. The path must end in /sftp."
            )
    stamp = root / ".installed.json"
    if stamp.exists():
        prev = json.loads(stamp.read_text("utf8"))
        if prev != spec or not all(
            (root / f).is_file()
            for f in ["compose.yaml", "Caddyfile", "services.env", "panel.json"]
        ):
            raise ValueError(
                "This configuration does not match the previous installation. No files were changed."
            )
        print("Existing settings and keys were preserved.")
        return
    native = (root / "Zonely-Game-WAF.exe").is_file() and bool(spec.get("game_origin"))
    generate(
        site,
        features,
        spec.get("origin", ""),
        out=root,
        game_origin=spec.get("game_origin", ""),
        game_port=spec.get("game_port", 25565),
        native_game=native,
        game_origins=spec.get("game_origins", {}),
    )
    if native:
        (root / "game.enabled").write_text("1", encoding="ascii")
    with stamp.open("x", encoding="utf8") as fp:
        json.dump(spec, fp)
    print("Ready - " + site + " - " + ", ".join(features))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        prepare(Path(__file__).resolve().parent)
    except json.JSONDecodeError as ex:
        raise SystemExit(
            f"Invalid JSON at line {ex.lineno}, column {ex.colno}. Check setup.json and the installation record."
        ) from None
    except FileNotFoundError as ex:
        raise SystemExit(
            "Missing file: "
            + Path(ex.filename).name
            + ". Check the GitHub package and service settings."
        )
    except (ValueError, KeyError, TypeError) as ex:
        raise SystemExit("Setup: " + str(ex))
