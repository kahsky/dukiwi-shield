"""The Link Guard extension follows the updates of the Dukiwi repository in Chromium browsers (2.9.13)."""
import json
import os
import subprocess
import sys

import _harness as h

R = h.Results("Extension update")
root = h.tmpdir("browser-setup")
ext = os.path.join(root, "ext")
os.makedirs(ext)
url = "https://www.dukiwi.com/repo/extensions/urlguard-update.xml"
json.dump({"version": "9.9.9", "chrome_id": "a" * 32, "gecko_ids": [], "update_url": url}, open(os.path.join(ext, "manifest-info.json"), "w"))
env = dict(os.environ, CLAMAV_SETUP_ROOT=root, CLAMAV_SETUP_EXT_DIR=ext)
r = subprocess.run([sys.executable, os.path.join(h.CODE, "dukiwi-shield-browser-setup"), "install"], env=env, capture_output=True, text=True)
try:
    entry = json.load(open(root + "/etc/opt/chrome/policies/managed/dukiwi-shield.json"))["ExtensionSettings"]["a" * 32]
except (OSError, ValueError, KeyError) as e:
    entry = {"error": str(e), "stderr": r.stderr[-300:]}
R.check("policy: the repository address is also used for updates (override_update_url), not only for the first installation",
        entry.get("update_url") == url and entry.get("override_update_url") is True and entry.get("installation_mode") == "normal_installed", entry)
tpl = open(os.path.join(h.CODE, "extensions/manifests/chromium.json"), encoding="utf-8").read() if os.path.isdir(os.path.join(h.CODE, "extensions/manifests")) else ""
if tpl:
    R.check("the Chromium extension names its own update address", '"update_url": "__UPDATE_URL__"' in tpl)
else:
    R.skip("the Chromium extension names its own update address", "sources of the extensions not in the tested copy")
R.done()
