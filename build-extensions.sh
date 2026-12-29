#!/bin/bash
# Builds the "Link Guard" (Firefox, Chrome/Chromium/Edge/Brave) and "E-mail Protection" (Thunderbird) extensions
# in dist/extensions/:
#   urlguard-chromium/  urlguard-firefox/  mailguard-thunderbird/   (unpacked folders, installable by hand)
#   dukiwi-shield-urlguard-firefox.xpi  dukiwi-shield-mailguard.xpi  dukiwi-shield-urlguard-chromium.zip
#   dukiwi-shield-urlguard-<version>.crx + urlguard-update.xml      (if Google Chrome is installed: CRX packing)
#   manifest-info.json (Chrome ID derived from the key, Gecko IDs, update URL)
# The Chrome private key (chrome-extension.pem) lives in ../repo/keys/ (never in git); generated if missing.
# Usage: ./build-extensions.sh [--quiet]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(sed -n 's/^VERSION="\(.*\)"/\1/p' "$SCRIPT_DIR/build-deb.sh" | head -1)"
OUT="$SCRIPT_DIR/dist/extensions"
KEY="${CLAMAV_EXT_KEY:-$SCRIPT_DIR/../repo/keys/chrome-extension.pem}"
UPDATE_URL="${CLAMAV_EXT_UPDATE_URL:-https://www.dukiwi.com/repo/extensions/urlguard-update.xml}"
CRX_BASE="${CLAMAV_EXT_CRX_BASE:-https://www.dukiwi.com/repo/extensions}"
QUIET="${1:-}"
say() { [ "$QUIET" = "--quiet" ] || echo "$@"; }

rm -rf "$OUT"
mkdir -p "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ── Chrome key: stable extension ID (manifest "key") and CRX signature ──
if [ ! -f "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    openssl genrsa -out "$KEY" 2048 2>/dev/null
    chmod 600 "$KEY"
    say "  clé Chrome générée : $KEY"
fi
PUB_DER="$TMP/pub.der"
openssl rsa -in "$KEY" -pubout -outform DER -out "$PUB_DER" 2>/dev/null
PUB_B64="$(base64 -w0 "$PUB_DER")"
CHROME_ID="$(sha256sum "$PUB_DER" | head -c 32 | tr '0-9a-f' 'a-p')"

# ── PNG icons: the application's green shield (icons/shield-green.svg) at the manifest sizes ──
# Rendered with librsvg (the shield fills the square: the SVG keeps a margin that makes a 16 px icon too small);
# without librsvg, a plain shield drawn with PIL.
mkdir -p "$TMP/icons"
python3 - "$TMP/icons" "$SCRIPT_DIR/icons/shield-green.svg" <<'PY'
import sys
out, svg = sys.argv[1:3]
BOX = (9.0, 1.0, 54.0, 68.0)                     # x, y, width, height of the shield (shadow included) in the 72×72 drawing
try:
    import cairo
    import gi
    gi.require_version("Rsvg", "2.0")
    from gi.repository import Rsvg
    handle = Rsvg.Handle.new_from_file(svg)
    for s in (16, 32, 48, 128):
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, s, s)
        ctx = cairo.Context(surface)
        k = s / max(BOX[2], BOX[3])
        ctx.translate((s - BOX[2] * k) / 2 - BOX[0] * k, (s - BOX[3] * k) / 2 - BOX[1] * k)
        ctx.scale(k, k)
        rect = Rsvg.Rectangle()
        rect.x, rect.y, rect.width, rect.height = 0, 0, 72, 72
        handle.render_document(ctx, rect)
        surface.write_to_png(f"{out}/{s}.png")
    sys.exit(0)
except Exception as e:  # noqa: BLE001
    print(f"  icons: librsvg unavailable ({e}), plain shield drawn instead (sudo apt install gir1.2-rsvg-2.0)", file=sys.stderr)
from PIL import Image, ImageDraw
out = sys.argv[1]
for s in (16, 32, 48, 128):
    k = 8                                        # suréchantillonnage pour des bords lisses
    S = s * k
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    pts = [(S*0.5, S*0.03), (S*0.93, S*0.18), (S*0.90, S*0.58), (S*0.5, S*0.97), (S*0.10, S*0.58), (S*0.07, S*0.18)]
    d.polygon(pts, fill=(22, 163, 74, 255))
    d.polygon([(x*0.86 + S*0.07, y*0.86 + S*0.07) for x, y in pts], fill=(34, 197, 94, 255))
    w = max(2, int(S * 0.11))
    d.line([(S*0.30, S*0.50), (S*0.45, S*0.65), (S*0.72, S*0.34)], fill=(255, 255, 255, 255), width=w, joint="curve")
    im.resize((s, s), Image.LANCZOS).save(f"{out}/{s}.png")
PY

build_dir() {   # nom, manifeste, dossiers source…
    local name="$1" manifest="$2"; shift 2
    local dir="$OUT/$name"
    mkdir -p "$dir/icons"
    cp "$SCRIPT_DIR/extensions/common/client.js" "$dir/"
    cp -r "$SCRIPT_DIR/extensions/common/_locales" "$dir/"
    for src in "$@"; do cp -r "$SCRIPT_DIR/extensions/$src"/. "$dir/"; done
    cp "$TMP/icons/"*.png "$dir/icons/"
    python3 - "$SCRIPT_DIR/extensions/manifests/$manifest" "$dir/manifest.json" "$VERSION" "$PUB_B64" "$UPDATE_URL" <<'PY'
import json, sys
src, dst, version, key, update_url = sys.argv[1:6]
text = open(src, encoding="utf-8").read().replace("__VERSION__", version).replace("__KEY__", key).replace("__UPDATE_URL__", update_url)
m = json.loads(text)
with open(dst, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2, ensure_ascii=False)
PY
}
build_dir urlguard-chromium chromium.json browser
build_dir urlguard-firefox firefox.json browser
build_dir mailguard-thunderbird thunderbird.json thunderbird

# ── Archives: XPI (Firefox, Thunderbird) and ZIP (Chrome, "Load unpacked" or store) ──
(cd "$OUT/urlguard-firefox" && zip -qr -X "$OUT/dukiwi-shield-urlguard-firefox.xpi" .)
(cd "$OUT/mailguard-thunderbird" && zip -qr -X "$OUT/dukiwi-shield-mailguard.xpi" .)
(cd "$OUT/urlguard-chromium" && zip -qr -X "$OUT/dukiwi-shield-urlguard-chromium.zip" .)

# ── CRX signed with the key (CRX3 packer in Python) and update.xml for installation by policy ──
CRX_NAME="dukiwi-shield-urlguard-$VERSION.crx"
CRX_OK=false
if CRX_ID="$(python3 "$SCRIPT_DIR/crx3-pack.py" "$OUT/urlguard-chromium" "$KEY" "$OUT/$CRX_NAME" 2>/dev/null)" && [ -s "$OUT/$CRX_NAME" ]; then
    if [ "$CRX_ID" = "$CHROME_ID" ]; then CRX_OK=true; else echo "  ⚠ identifiant CRX $CRX_ID ≠ $CHROME_ID" >&2; rm -f "$OUT/$CRX_NAME"; fi
fi
cat > "$OUT/urlguard-update.xml" <<EOF
<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='$CHROME_ID'>
    <updatecheck codebase='$CRX_BASE/$CRX_NAME' version='$VERSION' />
  </app>
</gupdate>
EOF

cat > "$OUT/manifest-info.json" <<EOF
{
  "version": "$VERSION",
  "chrome_id": "$CHROME_ID",
  "gecko_ids": ["urlguard@dukiwi-shield.dukiwi.com", "mailguard@dukiwi-shield.dukiwi.com"],
  "native_host": "dukiwi_shield",
  "update_url": "$UPDATE_URL",
  "crx": $([ "$CRX_OK" = true ] && echo "\"$CRX_NAME\"" || echo null),
  "firefox_xpi_url": "$CRX_BASE/dukiwi-shield-urlguard-firefox.xpi",
  "thunderbird_xpi": "/opt/dukiwi-shield/extensions/dukiwi-shield-mailguard.xpi"
}
EOF
say "  ✅ Extensions $VERSION : chrome id $CHROME_ID, CRX $([ "$CRX_OK" = true ] && echo oui || echo non) → $OUT"
