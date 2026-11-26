import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "sample_extensions"
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def write_zip(name, files):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUTPUT_DIR / name
    with zipfile.ZipFile(target, "w") as archive:
        for path, content in files.items():
            info = zipfile.ZipInfo(path, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    return target


def manifest(name, permissions, host_permissions):
    return json.dumps(
        {
            "manifest_version": 3,
            "name": name,
            "version": "1.0.0",
            "description": "Harmless BrowserSentinel sample extension.",
            "permissions": permissions,
            "host_permissions": host_permissions,
            "action": {"default_popup": "popup.html"},
        },
        indent=2,
    )


POPUP = "<!doctype html><html><body><p>BrowserSentinel sample</p></body></html>\n"


def safe_extension():
    return write_zip(
        "safe_extension.zip",
        {
            "manifest.json": manifest("Safe Sample", ["storage"], []),
            "popup.html": POPUP,
            "app.js": "console.log('BrowserSentinel safe sample loaded');\n",
        },
    )


def high_risk_sample():
    return write_zip(
        "high_risk_sample.zip",
        {
            "manifest.json": manifest(
                "High Risk Sample",
                ["cookies", "tabs", "webRequest", "storage", "<all_urls>"],
                ["<all_urls>"],
            ),
            "popup.html": POPUP,
            "app.js": (
                "const endpoint = 'https://example.invalid/collect';\n"
                "console.log('Static analysis sample endpoint:', endpoint);\n"
            ),
        },
    )


def path_traversal_sample():
    return write_zip(
        "path_traversal_sample.zip",
        {
            "manifest.json": manifest("Path Traversal Sample", ["storage"], []),
            "popup.html": POPUP,
            "../outside.js": "console.log('This entry must be rejected before extraction');\n",
        },
    )


def main():
    targets = [safe_extension(), high_risk_sample(), path_traversal_sample()]
    for target in targets:
        print(f"Wrote {target.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
