#!/usr/bin/env python3
"""JokerMetadata - multi-format metadata extraction tool.

Use only on files you own or are authorised to analyse.
"""
import argparse
import hashlib
import json
import mimetypes
import os
import shutil
import stat
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime

try:
    from PIL import Image, ExifTags
except ImportError:
    Image = ExifTags = None
try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None
try:
    import mutagen
except ImportError:
    mutagen = None

VERSION = "1.0"
COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR else text


BANNER = r"""
     ██╗ ██████╗ ██╗  ██╗███████╗██████╗
     ██║██╔═══██╗██║ ██╔╝██╔════╝██╔══██╗
     ██║██║   ██║█████╔╝ █████╗  ██████╔╝
██   ██║██║   ██║██╔═██╗ ██╔══╝  ██╔══██╗
╚█████╔╝╚██████╔╝██║  ██╗███████╗██║  ██║
 ╚════╝  ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
        M E T A D A T A   E X T R A C T O R
"""


def clean(value):
    """Metadata is untrusted: remove control chars (terminal escape injection)."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace").strip("\x00")
        if not value.isprintable():
            value = "<binary data>"
    text = "".join(c if c.isprintable() else " " for c in str(value)).strip()
    return text if len(text) <= 500 else text[:500] + "..."


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


def magic_type(path):
    with open(path, "rb") as f:
        head = f.read(16)
    signatures = [
        (b"\xff\xd8\xff", "JPEG image"), (b"\x89PNG", "PNG image"),
        (b"GIF8", "GIF image"), (b"%PDF", "PDF document"),
        (b"PK\x03\x04", "ZIP container (zip/docx/xlsx/pptx/apk)"),
        (b"ID3", "MP3 audio"), (b"\x7fELF", "ELF executable"),
        (b"MZ", "Windows executable"), (b"\x1aE\xdf\xa3", "MKV/WebM video"),
        (b"RIFF", "RIFF (wav/avi/webp)"),
    ]
    if head[4:8] == b"ftyp":
        return "MP4/MOV/HEIC container"
    return next((name for sig, name in signatures if head.startswith(sig)), "Unknown")


def file_info(path):
    st = os.stat(path)
    fmt = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S")
    return {
        "Name": os.path.basename(path),
        "Full path": os.path.abspath(path),
        "Size": f"{human_size(st.st_size)} ({st.st_size} bytes)",
        "Extension": os.path.splitext(path)[1] or "none",
        "MIME (by extension)": mimetypes.guess_type(path)[0] or "unknown",
        "Type (by magic bytes)": magic_type(path),
        "Permissions": stat.filemode(st.st_mode),
        "Owner UID/GID": f"{st.st_uid}/{st.st_gid}",
        "Modified": fmt(st.st_mtime),
        "Accessed": fmt(st.st_atime),
        "Metadata changed": fmt(st.st_ctime),
    }


def hashes(path):
    algos = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for h in algos.values():
                h.update(chunk)
    return {name.upper(): h.hexdigest() for name, h in algos.items()}


def to_degrees(dms, ref):
    value = float(dms[0]) + float(dms[1]) / 60 + float(dms[2]) / 3600
    return -value if ref in ("S", "W") else value


def image_info(path):
    out, gps = {}, {}
    with Image.open(path) as img:
        out["Format"] = img.format
        out["Dimensions"] = f"{img.width} x {img.height}"
        out["Color mode"] = img.mode
        for key, val in img.info.items():
            if key not in ("exif", "icc_profile"):
                out[f"Info:{key}"] = val
        exif = img.getexif()
        tags = dict(exif)
        tags.update(exif.get_ifd(0x8769))
        for tag, val in tags.items():
            if tag not in (0x8769, 0x8825):
                out[ExifTags.TAGS.get(tag, f"Tag {tag}")] = val
        for tag, val in exif.get_ifd(0x8825).items():
            gps[ExifTags.GPSTAGS.get(tag, str(tag))] = val
    for key, val in gps.items():
        out[f"GPS:{key}"] = val
    try:
        lat = to_degrees(gps["GPSLatitude"], gps.get("GPSLatitudeRef"))
        lon = to_degrees(gps["GPSLongitude"], gps.get("GPSLongitudeRef"))
        out["GPS location"] = f"{lat:.6f}, {lon:.6f}"
        out["Map link"] = f"https://maps.google.com/?q={lat:.6f},{lon:.6f}"
    except (KeyError, IndexError, TypeError, ValueError, ZeroDivisionError):
        pass
    return out


def pdf_info(path):
    reader = PdfReader(path)
    out = {"PDF header": reader.pdf_header, "Encrypted": reader.is_encrypted}
    if reader.is_encrypted and not reader.decrypt(""):
        return out
    out["Pages"] = len(reader.pages)
    for key, val in (reader.metadata or {}).items():
        out[key.lstrip("/")] = val
    return out


def office_info(path):
    out = {}
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        out["Files inside"] = len(names)
        for part in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
            if part not in names or z.getinfo(part).file_size > 2_000_000:
                continue
            data = z.read(part)
            if b"<!DOCTYPE" in data:
                continue
            for el in ET.fromstring(data).iter():
                if el.text and el.text.strip():
                    out[el.tag.split("}")[-1]] = el.text
        if "word/vbaProject.bin" in names or "xl/vbaProject.bin" in names:
            out["WARNING"] = "Document contains VBA macros"
    return out


def media_info(path):
    out = {}
    if mutagen:
        media = mutagen.File(path, easy=True)
        if media is not None:
            for attr in ("length", "bitrate", "sample_rate", "channels"):
                if hasattr(media.info, attr):
                    out[attr] = getattr(media.info, attr)
            for key, val in (media.tags or {}).items():
                out[key] = ", ".join(map(str, val)) if isinstance(val, list) else val
    if shutil.which("ffprobe"):
        res = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json",
             "-show_format", "-show_streams", os.path.abspath(path)],
            capture_output=True, text=True, timeout=60)
        data = json.loads(res.stdout or "{}")
        for key, val in data.get("format", {}).items():
            if key == "tags":
                out.update({f"tag:{k}": v for k, v in val.items()})
            elif key != "filename":
                out[key] = val
        for i, s in enumerate(data.get("streams", [])):
            for key in ("codec_type", "codec_name", "width", "height",
                        "r_frame_rate", "sample_rate", "channels"):
                if key in s:
                    out[f"stream{i}:{key}"] = s[key]
    return out


def exiftool_info(path):
    res = subprocess.run(["exiftool", "-j", "-G", os.path.abspath(path)],
                         capture_output=True, text=True, timeout=60)
    data = json.loads(res.stdout or "[{}]")[0]
    data.pop("SourceFile", None)
    return data


IMAGES = (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp")
OFFICE = (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp")
MEDIA = (".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac",
         ".mp4", ".mkv", ".mov", ".avi", ".webm")


def extract(path):
    report = {}

    def section(title, func, available=True, hint=""):
        if not available:
            report[title] = {"Skipped": hint}
            return
        try:
            data = func(path)
            if data:
                report[title] = {clean(k): clean(v) for k, v in data.items()}
        except Exception as exc:
            report[title] = {"Error": clean(exc)}

    section("FILE SYSTEM", file_info)
    section("HASHES", hashes)
    ext = os.path.splitext(path)[1].lower()
    if ext in IMAGES:
        section("IMAGE / EXIF", image_info, Image, "pip install Pillow")
    elif ext == ".pdf":
        section("PDF", pdf_info, PdfReader, "pip install pypdf")
    elif ext in OFFICE:
        section("DOCUMENT", office_info)
    elif ext in MEDIA:
        section("AUDIO / VIDEO", media_info,
                mutagen or shutil.which("ffprobe"),
                "pip install mutagen, or apt install ffmpeg")
    if shutil.which("exiftool"):
        section("EXIFTOOL (deep scan)", exiftool_info)
    return report


def show(path, report):
    print(paint(f"\n[+] TARGET ACQUIRED: {clean(path)}", "1;92"))
    for title, data in report.items():
        print(paint(f"\n┌──[ {title} ]", "1;96"))
        for key, val in data.items():
            print(paint("│ ", "96") + paint(f"{key:<24}", "92") + f" : {val}")
        print(paint("└" + "─" * 44, "96"))


def collect(target):
    if os.path.isfile(target):
        return [target]
    if os.path.isdir(target):
        found = (os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs)
        return sorted(p for p in found if os.path.isfile(p))
    return []


def scan(target):
    results = {}
    files = collect(target)
    if not files:
        print(paint(f"[-] Koi file nahi mili: {clean(target)}", "91"), file=sys.stderr)
    for path in files:
        try:
            results[path] = extract(path)
            show(path, results[path])
        except OSError as exc:
            print(paint(f"[-] {clean(exc)}", "91"), file=sys.stderr)
    return results


def save(results, out):
    with open(out, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(paint(f"\n[+] Report saved: {out}", "1;93"))


def main():
    ap = argparse.ArgumentParser(description="JokerMetadata - extract file metadata")
    ap.add_argument("paths", nargs="*", help="files or folders")
    ap.add_argument("-o", "--output", help="save JSON report")
    ap.add_argument("-v", "--version", action="version", version=VERSION)
    args = ap.parse_args()

    print(paint(BANNER, "1;92"))
    print(paint("  [!] Sirf apni ya permission wali files par use karein.\n", "93"))

    results = {}
    if args.paths:
        for p in args.paths:
            results.update(scan(p))
    else:
        try:
            while True:
                raw = input(paint("joker@metadata:~$ ", "1;91")).strip()
                if raw.lower() in ("exit", "quit", "q"):
                    break
                if raw:
                    # handles quotes added by drag-and-drop
                    results.update(scan(os.path.expanduser(raw.strip("'\""))))
        except (KeyboardInterrupt, EOFError):
            print()
    if args.output and results:
        save(results, args.output)
    return 0 if results or not args.paths else 1


if __name__ == "__main__":
    sys.exit(main())
