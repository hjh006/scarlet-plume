"""Package the extension into Vite's existing public directory, using stdlib."""
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZipFile, ZIP_DEFLATED

source = Path(__file__).resolve().parent
target_dir = source.parents[1] / "governance" / "static" / "extensions"
target_dir.mkdir(parents=True, exist_ok=True)
extension_files = ["manifest.json", "collect.js", "popup.html", "popup.css", "popup.js", "README.md"]


def pack(name, files, prefix=""):
    # Vite may serve downloads while a new package is being built.
    with NamedTemporaryFile(dir=target_dir, delete=False) as temporary:
        staging = Path(temporary.name)
    try:
        with ZipFile(staging, "w", ZIP_DEFLATED) as archive:
            for item in files:
                archive.write(source / item, prefix + item)
        with ZipFile(staging) as archive:
            if damaged := archive.testzip():
                raise ValueError(f"Corrupt extension member: {damaged}")
        staging.chmod(0o644)
        staging.replace(target_dir / name)
    finally:
        staging.unlink(missing_ok=True)


pack("browser-field-labeler.zip", extension_files + ["package.json", "test.mjs", "pack.py"], "browser-field-labeler/")
# Firefox's temporary add-on loader expects manifest.json at the archive root.
pack("browser-field-labeler-firefox.zip", extension_files)
print("Packaged Chrome/Edge and Firefox browser field labelers into governance/static/extensions")
