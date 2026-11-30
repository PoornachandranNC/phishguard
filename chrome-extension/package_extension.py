"""
package_extension.py — Validate Manifest V3 Chrome Extension and build a
Chrome Web Store-ready ZIP archive under chrome-extension/dist/.
"""

import json
import os
import sys
import zipfile

EXT_DIR = os.path.dirname(os.path.abspath(__file__))
DIST_DIR = os.path.join(EXT_DIR, "dist")

REQUIRED_FILES = [
    "manifest.json",
    "background.js",
    "content/content.js",
    "popup/popup.html",
    "popup/popup.css",
    "popup/popup.js",
    "options/options.html",
    "icons/icon16.png",
    "icons/icon32.png",
    "icons/icon48.png",
    "icons/icon128.png",
]


def main():
    manifest_path = os.path.join(EXT_DIR, "manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    assert manifest.get("manifest_version") == 3, "manifest_version must be 3"
    version = manifest["version"]

    # Verify all required files and all icon paths referenced in manifest exist
    for rel in REQUIRED_FILES:
        full = os.path.join(EXT_DIR, rel)
        if not os.path.isfile(full):
            print(f"ERROR: Missing required extension file: {rel}")
            sys.exit(1)

    for size, icon_rel in manifest.get("icons", {}).items():
        if not os.path.isfile(os.path.join(EXT_DIR, icon_rel)):
            print(f"ERROR: Missing icon for size {size}: {icon_rel}")
            sys.exit(1)

    os.makedirs(DIST_DIR, exist_ok=True)
    zip_name = f"phishguard-extension-v{version}.zip"
    zip_path = os.path.join(DIST_DIR, zip_name)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in REQUIRED_FILES:
            zf.write(os.path.join(EXT_DIR, rel), arcname=rel)

    size_kb = os.path.getsize(zip_path) / 1024
    print(f"OK: Packaged {zip_path} ({size_kb:.1f} KB, {len(REQUIRED_FILES)} files)")


if __name__ == "__main__":
    main()
