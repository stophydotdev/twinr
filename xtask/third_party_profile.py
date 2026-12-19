"""Derive Safari on iOS from twinr's byte-captured Safari on macOS and leyline-http's capture of
a real iPhone.

The iPhone capture (tls.peet.ws JSON) must show the macOS profile's TLS ClientHello and HTTP/2
fingerprint exactly; only the user agent and version are taken from it. The templates the iPhone
capture does not show, HTTP/1.1 and form posts, are left out.

usage: python3 xtask/third_party_profile.py <leyline captures folder>
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROFILES = ROOT / "crates" / "twinr" / "profiles"
CAPTURE = "safari-ios-27.0-iphone16,2-device.json"


def seen(capture, name):
    frames = capture["http2"]["sent_frames"]
    headers = next(frame["headers"] for frame in frames if frame.get("frame_type") == "HEADERS")
    pairs = [header.split(": ", 1) for header in headers if not header.startswith(":")]
    return {
        "capture": name,
        "ja4": capture["tls"]["ja4"],
        "akamai": capture["http2"]["akamai_fingerprint"],
        "user-agent": capture["user_agent"],
        "headers": ", ".join(pair[0] for pair in pairs),
    }


def main():
    capture = json.loads((pathlib.Path(sys.argv[1]) / CAPTURE).read_text())
    macos = json.loads((PROFILES / "safari" / "27.json").read_text())
    agent = capture["user_agent"]
    platform = re.search(r"\(([^)]*)\)", agent).group(1)
    version = re.search(r"Version/([0-9.]+)", agent).group(1)
    headers = macos["headers"]
    headers["navigation"] = [
        [name, agent.replace(platform, "{user_agent_platform}") if name == "user-agent" else value]
        for name, value in headers["navigation"]
    ]
    for template in ("post", "navigation_post", "http1", "http1_insecure", "http1_post", "http1_insecure_post"):
        headers[template] = []
    profile = {
        **macos,
        "browser": "safari-ios",
        "version": version,
        "build": f"Safari {version} on an iPhone (iPhone16,2), checked against a third-party capture: leyline-http {CAPTURE}",
        "headers": headers,
    }
    folder = PROFILES / "safari-ios"
    folder.mkdir(exist_ok=True)
    (folder / "27.json").write_text(json.dumps(profile, indent=2) + "\n")
    (folder / "os.json").write_text(json.dumps({"ios": {"user_agent_platform": platform}}, indent=2) + "\n")
    (folder / "third-party.ios.json").write_text(json.dumps({"27": seen(capture, CAPTURE)}, indent=2) + "\n")


if __name__ == "__main__":
    main()
