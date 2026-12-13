"""Build the unpacked Firefox and Chrome recorder folders."""
import json
from pathlib import Path
from shutil import copyfile

source = Path(__file__).resolve().parent
root = source.parent / "target" / "browser-extension"
for browser in ("firefox", "chrome"):
    folder = root / browser
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {
        "manifest_version": 3,
        "name": "RustScope Recorder",
        "version": "0.1.0",
        "description": "Review response headers from one RustScope project tab.",
        "permissions": ["activeTab", "scripting", "webRequest"],
        "optional_host_permissions": ["http://*/*", "https://*/*"],
        "action": {"default_popup": "popup.html"},
    }
    if browser == "firefox":
        manifest["background"] = {"scripts": ["records.js", "background.js"]}
        manifest["browser_specific_settings"] = {"gecko": {"id": "recorder@rustscope.local"}}
    else:
        manifest["background"] = {"service_worker": "worker.js"}
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    for name in ("records.js", "background.js", "bridge.js", "popup.html", "popup.js", "worker.js"):
        copyfile(source / name, folder / name)
    print(folder)
