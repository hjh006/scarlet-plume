"""Build a pilot with one exact origin and managed form path."""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile


CATEGORIES = ("email", "phone", "national_id", "financial_account")
SOURCE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--page", required=True)
    parser.add_argument("--mode", required=True, choices=("observe", "block"))
    parser.add_argument("--category", required=True, action="append", choices=CATEGORIES)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        parsed = urlsplit(args.origin)
        host = parsed.hostname or ""
        labels = host.split(".")
        default_port = 443 if parsed.scheme == "https" else 80
        port = parsed.port
        origin = f"{parsed.scheme}://{host}" + (f":{port}" if port and port != default_port else "")
        if (origin != args.origin or len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ) or parsed.scheme != "https" and (parsed.scheme != "http" or host != "127.0.0.1")):
            raise ValueError("origin must be a canonical HTTPS origin, or HTTP on 127.0.0.1")
        if not re.fullmatch(r"(?:/[a-zA-Z0-9_-]+)+", args.page):
            raise ValueError("page must be a slash-separated path with ASCII alphanumeric components, underscores or hyphens")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", args.version):
            raise ValueError("invalid policy version")
        if len(set(args.category)) != len(args.category):
            raise ValueError("duplicate category")
    except ValueError as error:
        parser.error(str(error))

    manifest = json.loads((SOURCE / "manifest.json").read_text(encoding="utf-8"))
    manifest["content_scripts"][0]["matches"] = [f"{parsed.scheme}://{host}{args.page}*"]
    policy = {"version": args.version, "origin": origin, "page": args.page, "mode": args.mode, "categories": args.category}
    with ZipFile(args.output, "x", ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        archive.writestr("policy.js", "globalThis.ScarletAIDLPPolicy = Object.freeze(" + json.dumps(policy) + ");\n")
        for file in ("inspection.js", "content.js"):
            archive.write(SOURCE / file, file)


if __name__ == "__main__":
    main()
