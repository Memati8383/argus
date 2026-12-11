"""Utilities Toolkit: encoding, hashing, jwt, iocs, exif, cidr, generators."""
from __future__ import annotations

import base64
import binascii
import codecs
import datetime as dt
import hashlib
import html
import ipaddress
import json
import math
import random
import re
import string
import struct
import urllib.parse
import uuid as _uuid
from pathlib import Path

from .. import store, theme, ui


# --------------------------------------------------------------------------- codecs
def _b(x: bytes) -> str:
    return x.decode("utf-8", "replace")


def b64e(text: str, extra: str = "") -> str:
    raw = text.encode()
    out = base64.urlsafe_b64encode(raw) if extra == "url" else base64.b64encode(raw)
    return out.decode()


def b64d(text: str, extra: str = "") -> str:
    t = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        return _b(base64.b64decode(t, validate=True))
    except Exception as exc:
        raise ValueError("gecersiz base64 girdisi") from exc


def b32e(text: str, extra: str = "") -> str:
    return base64.b32encode(text.encode()).decode()


def b32d(text: str, extra: str = "") -> str:
    t = text.strip()
    t += "=" * (-len(t) % 8)
    return _b(base64.b32decode(t))


def urle(text: str, extra: str = "") -> str:
    return urllib.parse.quote(text, safe="")


def urld(text: str, extra: str = "") -> str:
    return urllib.parse.unquote(text)


def hexe(text: str, extra: str = "") -> str:
    return text.encode().hex()


def hexd(text: str, extra: str = "") -> str:
    t = re.sub(r"[^0-9a-fA-F]", "", text)
    if not t:
        raise ValueError("gecersiz hex girdisi")
    if len(t) % 2:
        raise ValueError("hex uzunlugu cift olmali")
    return _b(binascii.unhexlify(t))


def bine(text: str, extra: str = "") -> str:
    return " ".join(f"{b:08b}" for b in text.encode())


def bind(text: str, extra: str = "") -> str:
    bits = re.sub(r"[^01]", "", text)
    return _b(bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits) - 7, 8)))


def rot13(text: str, extra: str = "") -> str:
    return codecs.encode(text, "rot13")


def rot47(text: str, extra: str = "") -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in text)


def reverse(text: str, extra: str = "") -> str:
    return text[::-1]


def leet(text: str, extra: str = "") -> str:
    table = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7", "b": "8", "g": "9"})
    return text.lower().translate(table)


def htmlent(text: str, extra: str = ""):
    return html.escape(text) if extra != "dec" else html.unescape(text)


def puny(text: str, extra: str = "") -> str:
    if extra == "dec":
        return text.encode().decode("idna")
    return text.encode("idna").decode()


def morse(text: str, extra: str = "") -> str:
    table = {
        "a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.",
        "h": "....", "i": "..", "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.",
        "o": "---", "p": ".--.", "q": "--.-", "r": ".-.", "s": "...", "t": "-", "u": "..-",
        "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..", "0": "-----",
        "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
        "7": "--...", "8": "---..", "9": "----.",
    }
    if extra == "dec":
        rev = {v: k for k, v in table.items()}
        return "".join(rev.get(tok, "?") for tok in text.split())
    return " ".join(table.get(ch, ch) for ch in text.lower())


# --------------------------------------------------------------------------- hashes
def _hash(algo: str, text: str, extra: str = "") -> str:
    try:
        return hashlib.new(algo, text.encode()).hexdigest()
    except Exception as exc:  # noqa: BLE001
        return f"hata: {exc}"


def hashid(text: str, extra: str = "") -> str:
    t = text.strip()
    guesses = []
    if re.fullmatch(r"[a-f0-9]{32}", t, re.I):
        guesses = ["MD5", "NTLM", "MD4"]
    elif re.fullmatch(r"[a-f0-9]{40}", t, re.I):
        guesses = ["SHA1", "MySQL5", "RIPEMD160"]
    elif re.fullmatch(r"[a-f0-9]{56}", t, re.I):
        guesses = ["SHA224"]
    elif re.fullmatch(r"[a-f0-9]{64}", t, re.I):
        guesses = ["SHA256", "Keccak256", "Blake2s"]
    elif re.fullmatch(r"[a-f0-9]{96}", t, re.I):
        guesses = ["SHA384"]
    elif re.fullmatch(r"[a-f0-9]{128}", t, re.I):
        guesses = ["SHA512", "Whirlpool"]
    elif t.startswith("$2a$") or t.startswith("$2b$") or t.startswith("$2y$"):
        guesses = ["bcrypt"]
    elif t.startswith("$argon2"):
        guesses = ["argon2"]
    elif t.startswith("$1$"):
        guesses = ["MD5-crypt"]
    elif t.startswith("$5$"):
        guesses = ["SHA256-crypt"]
    elif t.startswith("$6$"):
        guesses = ["SHA512-crypt"]
    elif t.startswith("$pbkdf2"):
        guesses = ["PBKDF2"]
    elif re.fullmatch(r"[A-Za-z0-9+/]{27}=?", t):
        guesses = ["MySQL PASSWORD()", "base64 (27 char)"]
    if not guesses:
        return "bilinmeyen format"
    return ", ".join(guesses)


def jwt_decode(token: str, extra: str = "") -> str:
    parts = token.strip().split(".")
    if len(parts) < 2:
        return "gecersiz jwt"
    out = []
    for label, seg in zip(("header", "payload"), parts[:2]):
        pad = seg + "=" * (-len(seg) % 4)
        try:
            obj = json.loads(base64.urlsafe_b64decode(pad))
            out.append(f"{label}:\n{json.dumps(obj, indent=2, ensure_ascii=False)}")
        except Exception as exc:  # noqa: BLE001
            out.append(f"{label}: decode hatasi ({exc})")
    if len(parts) > 2:
        out.append(f"signature: {parts[2][:40]}...")
    return "\n".join(out)


# --------------------------------------------------------------------------- iocs
IOC_PATTERNS = {
    "email": r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
    "url": r"https?://[^\s\"'<>)]+",
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "ipv6": r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "btc": r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    "eth": r"\b0x[a-fA-F0-9]{40}\b",
    "domain": r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|dev|ru|tr|de|uk|info|xyz|app|cloud|gov|edu|co)\b",
}


def iocs(text: str, extra: str = "") -> str:
    found: dict[str, list[str]] = {}
    for name, pattern in IOC_PATTERNS.items():
        hits = []
        for m in re.findall(pattern, text):
            if m not in hits:
                hits.append(m)
        if hits:
            found[name] = hits
    if not found:
        return "IOC bulunamadi"
    lines = []
    for name, hits in found.items():
        lines.append(f"[{name}] {len(hits)}")
        for h in hits[:40]:
            lines.append("  " + h)
    return "\n".join(lines)


# --------------------------------------------------------------------------- exif
_TAGS = {
    0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x011A: "XResolution",
    0x011B: "YResolution", 0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime",
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram", 0x8827: "ISO",
    0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x920A: "FocalLength",
    0x9286: "UserComment", 0xA002: "PixelXDimension", 0xA003: "PixelYDimension",
    0xA405: "FocalLengthIn35mm", 0xA430: "CameraOwnerName", 0xA431: "BodySerialNumber",
    0xA434: "LensModel",
    0x0001: "GPSLatitudeRef", 0x0002: "GPSLatitude", 0x0003: "GPSLongitudeRef",
    0x0004: "GPSLongitude", 0x0005: "GPSAltitudeRef", 0x0006: "GPSAltitude",
    0x0007: "GPSTimeStamp", 0x001D: "GPSDateStamp",
}

_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


def _read_ifd(buf: bytes, off: int, endian: str) -> dict:
    out: dict[int, object] = {}
    if off + 2 > len(buf):
        return out
    count = struct.unpack_from(endian + "H", buf, off)[0]
    for i in range(count):
        base = off + 2 + i * 12
        if base + 12 > len(buf):
            break
        tag, typ, cnt = struct.unpack_from(endian + "HHI", buf, base)
        raw = buf[base + 8 : base + 12]
        size = _TYPE_SIZE.get(typ, 1) * cnt
        if size <= 4:
            data = raw[:size]
        else:
            voff = struct.unpack_from(endian + "I", raw, 0)[0]
            data = buf[voff : voff + size]
        try:
            if typ == 2:
                val: object = data.split(b"\x00")[0].decode("utf-8", "replace").strip()
            elif typ in (5, 10):
                fmt = endian + ("II" if typ == 5 else "ii")
                pairs = []
                for j in range(0, min(len(data), 8 * cnt) - 7, 8):
                    num, den = struct.unpack_from(fmt, data, j)
                    pairs.append(num / den if den else 0.0)
                val = pairs[0] if cnt == 1 and pairs else pairs
            elif typ in (3, 4, 9):
                fmt = {3: "H", 4: "I", 9: "i"}[typ]
                val = list(struct.unpack_from(endian + fmt * min(cnt, 16), data, 0))
            elif typ == 1 or typ == 7:
                val = data.hex()
            else:
                val = data[:24].hex()
        except Exception:
            val = data[:16].hex()
        out[tag] = val
    return out


def _rational(v) -> float:
    try:
        if isinstance(v, list):
            return float(v[0])
        return float(v)
    except Exception:
        return 0.0


def _gps_coord(values, ref: str) -> float:
    try:
        nums = [float(str(x)) for x in values][:3]
        val = nums[0] + nums[1] / 60 + nums[2] / 3600
        if ref.upper() in ("S", "W"):
            val = -val
        return round(val, 7)
    except Exception:
        return 0.0


def exif(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {"error": f"dosya yok: {p}"}
    data = p.read_bytes()
    info: dict = {"file": str(p), "size": len(data)}
    if data.startswith(b"\xff\xd8"):
        idx = 2
        while idx + 4 <= len(data):
            if data[idx] != 0xFF:
                idx += 1
                continue
            marker = data[idx + 1]
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                idx += 2
                continue
            seg_len = int.from_bytes(data[idx + 2 : idx + 4], "big")
            if seg_len < 2:
                break
            if marker == 0xE1 and data[idx + 4 : idx + 10] == b"Exif\x00\x00":
                buf = data[idx + 10 : idx + 2 + seg_len]
                if len(buf) < 8:
                    info["_type"] = "jpeg (bozuk exif)"
                    break
                endian = "<" if buf[:2] == b"II" else ">"
                ifd0 = struct.unpack_from(endian + "I", buf, 4)[0]
                tags = _read_ifd(buf, ifd0, endian)
                exif_off = tags.get(0x8769)
                gps_off = tags.get(0x8825)
                if isinstance(exif_off, list) and exif_off:
                    tags.update(_read_ifd(buf, int(exif_off[0]), endian))
                if isinstance(gps_off, list) and gps_off:
                    tags.update(_read_ifd(buf, int(gps_off[0]), endian))
                for tag, val in tags.items():
                    name = _TAGS.get(tag)
                    if not name:
                        continue
                    if tag in (0x0002, 0x0004):
                        val = [str(v) for v in val]
                    info[name] = val
                if 0x0002 in tags and 0x0004 in tags:
                    info["GPS"] = (
                        _gps_coord(tags[0x0002], str(tags.get(0x0001, "N"))),
                        _gps_coord(tags[0x0004], str(tags.get(0x0003, "E"))),
                    )
                info["_type"] = "jpeg/exif"
                break
            idx += 2 + seg_len
        else:
            info["_type"] = "jpeg (exif yok)"
    elif data.startswith(b"\x89PNG"):
        info["_type"] = "png"
        idx = 8
        while idx + 8 <= len(data):
            length = int.from_bytes(data[idx : idx + 4], "big")
            ctype = data[idx + 4 : idx + 8]
            body = data[idx + 8 : idx + 8 + length]
            if ctype in (b"tEXt", b"iTXt", b"zTXt"):
                key, _, val = body.partition(b"\x00")
                info[key.decode("latin-1", "replace")] = val.decode("utf-8", "replace")[:200]
            if ctype == b"IEND":
                break
            idx += 12 + length
    else:
        info["_type"] = "bilinmeyen"
    return info


def exif_report(path: str) -> dict:
    info = exif(path)
    theme.section(f"Metadata: {path}")
    if "error" in info:
        theme.err(info["error"])
        return info
    theme.kv([(k, v) for k, v in info.items() if not k.startswith("_")][:40])
    tool = __import__("arguskit.platform_ops", fromlist=["x"]).BACKEND.which("exiftool")
    if tool:
        theme.note("tam dokum icin exiftool mevcut: " + tool)
    store.save_report("exif", f"exif:{Path(path).name}", info)
    return info


# --------------------------------------------------------------------------- misc
def epoch(text: str, extra: str = "") -> str:
    t = text.strip()
    if not t or t.lower() == "now":
        now = dt.datetime.now(dt.timezone.utc)
        return f"unix={int(now.timestamp())}\nutc={now.strftime('%Y-%m-%d %H:%M:%S')}\nlocal={dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    if re.fullmatch(r"\d{10,13}", t):
        val = int(t)
        if len(t) == 13:
            val //= 1000
        d = dt.datetime.fromtimestamp(val, dt.timezone.utc)
        return f"utc={d.strftime('%Y-%m-%d %H:%M:%S')}\nlocal={d.astimezone().strftime('%Y-%m-%d %H:%M:%S')}"
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%d.%m.%Y"):
        try:
            d = dt.datetime.strptime(t, fmt)
            return f"unix={int(d.timestamp())}\nutc={d.strftime('%Y-%m-%d %H:%M:%S')}"
        except ValueError:
            continue
    return "format taninmadi (unix veya YYYY-MM-DD)"


def cidr(text: str, extra: str = "") -> str:
    try:
        n = ipaddress.ip_network(text.strip(), strict=False)
    except Exception as exc:  # noqa: BLE001
        return f"hata: {exc}"
    lines = [
        f"network   {n.network_address}",
        f"netmask   {n.netmask}",
        f"wildcard  {n.hostmask}",
        f"broadcast {n.broadcast_address}",
        f"prefix    /{n.prefixlen}",
        f"adres     {n.num_addresses}",
    ]
    if n.num_addresses > 2:
        lines.append(f"kullanilabilir {n.network_address + 1} - {n.broadcast_address - 1} ({n.num_addresses - 2})")
    if n.prefixlen < 24:
        subs = list(n.subnets(new_prefix=min(24, n.prefixlen + 4)))[:8]
        lines.append("alt aglar: " + ", ".join(str(s) for s in subs))
    return "\n".join(lines)


def pw_strength(text: str, extra: str = "") -> str:
    classes = 0
    for pattern in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"):
        if re.search(pattern, text):
            classes += 1
    pool = {1: 26, 2: 52, 3: 62, 4: 95}[max(1, classes)]
    bits = len(text) * math.log2(pool)
    rating = "cok zayif" if bits < 30 else "zayif" if bits < 50 else "orta" if bits < 70 else "guclu" if bits < 100 else "cok guclu"
    return f"uzunluk={len(text)} sinif={classes} entropy={bits:.1f} bit -> {rating}"


def uuid_gen(text: str = "", extra: str = "") -> str:
    count = int(text) if text.strip().isdigit() else 1
    return "\n".join(str(_uuid.uuid4()) for _ in range(min(count, 50)))


def rand_gen(text: str, extra: str = "") -> str:
    n = int(text) if text.strip().isdigit() else 24
    alphabet = string.ascii_letters + string.digits
    if extra == "hex":
        alphabet = "0123456789abcdef"
    return "".join(random.SystemRandom().choice(alphabet) for _ in range(min(n, 512)))


def text_stats(text: str, extra: str = "") -> str:
    words = re.findall(r"\S+", text)
    return (
        f"karakter={len(text)} kelime={len(words)} satir={len(text.splitlines())} "
        f"benzersiz_karakter={len(set(text))} entropy={sum(-(text.count(ch)/len(text))*math.log2(text.count(ch)/len(text)) for ch in set(text)) if text else 0:.2f}"
    )


def chain(text: str, extra: str = "") -> str:
    ops = [o.strip() for o in (extra or "").split("|") if o.strip()]
    value = text
    for op in ops:
        fn = OPS.get(op)
        if not fn:
            return f"bilinmeyen op: {op} (mevcut: {', '.join(sorted(OPS))})"
        value = fn(value, "")
    return value


OPS = {
    "b64e": b64e, "b64d": b64d, "b64url": lambda t, e="": b64e(t, "url"),
    "b32e": b32e, "b32d": b32d, "urle": urle, "urld": urld,
    "hexe": hexe, "hexd": hexd, "bine": bine, "bind": bind,
    "rot13": rot13, "rot47": rot47, "reverse": reverse, "leet": leet,
    "html": htmlent, "htmld": lambda t, e="": html.unescape(t), "puny": puny, "morse": morse,
    "md5": lambda t, e="": _hash("md5", t), "sha1": lambda t, e="": _hash("sha1", t),
    "sha256": lambda t, e="": _hash("sha256", t), "sha512": lambda t, e="": _hash("sha512", t),
    "hashid": hashid, "jwt": jwt_decode, "iocs": iocs, "epoch": epoch, "cidr": cidr,
    "pw": pw_strength, "uuid": uuid_gen, "rand": rand_gen, "stats": text_stats,
    "upper": lambda t, e="": t.upper(), "lower": lambda t, e="": t.lower(),
    "swap": lambda t, e="": t.swapcase(), "title": lambda t, e="": t.title(),
}


def run(op: str, value: str, extra: str = "") -> str:
    fn = OPS.get(op)
    if not fn:
        return f"bilinmeyen op: {op}"
    try:
        return fn(value, extra)
    except Exception as exc:  # noqa: BLE001
        return f"hata: {type(exc).__name__}: {exc}"


def print_result(out: str) -> None:
    print()
    for line in out.splitlines() or [""]:
        print("  " + theme.c(line, "white"))


# --------------------------------------------------------------------------- menu
def menu() -> None:
    while True:
        ui.header("Utilities Toolkit")
        m = ui.Menu(
            "Utilities Toolkit",
            [
                ("1", "Encode / decode", "b64, b32, url, hex, bin, rot, morse"),
                ("2", "Hash", "md5/sha1/sha256/sha512"),
                ("3", "Hash tanima", "uzunluk ve prefix"),
                ("4", "JWT decode", "header + payload"),
                ("5", "IOC cikar", "email/ip/url/hash/btc"),
                ("6", "EXIF metadata", "jpeg/png"),
                ("7", "Timestamp", "unix <-> tarih"),
                ("8", "CIDR hesapla", "ag/mask/host"),
                ("9", "Sifre entropisi", ""),
                ("10", "Recipe chain", "b64d|hexe|md5"),
                ("11", "Uretici", "uuid / random"),
                ("12", "Metin araclari", "reverse, leet, stats"),
            ],
        )
        choice = m.run()
        if choice is None:
            return
        try:
            if choice == "1":
                op = ui.choose(
                    "islem",
                    [
                        ("b64e", "base64 encode"), ("b64d", "base64 decode"),
                        ("b32e", "base32 encode"), ("b32d", "base32 decode"),
                        ("urle", "url encode"), ("urld", "url decode"),
                        ("hexe", "hex encode"), ("hexd", "hex decode"),
                        ("bine", "binary encode"), ("bind", "binary decode"),
                        ("rot13", "rot13"), ("rot47", "rot47"),
                        ("morse", "morse encode"), ("htmle", "html escape"),
                        ("html", "html unescape"),
                    ],
                )
                value = ui.ask("deger")
                if op == "htmle":
                    print_result(html.escape(value))
                elif op == "html":
                    print_result(html.unescape(value))
                elif op == "morse":
                    print_result(morse(value))
                else:
                    print_result(run(op, value))
            elif choice == "2":
                algo = ui.choose("algo", [("md5", "MD5"), ("sha1", "SHA1"), ("sha256", "SHA256"), ("sha512", "SHA512")])
                print_result(_hash(algo, ui.ask("deger")))
            elif choice == "3":
                print_result(hashid(ui.ask("hash")))
            elif choice == "4":
                print_result(jwt_decode(ui.ask("jwt")))
            elif choice == "5":
                src = ui.ask("metin veya dosya yolu")
                text = Path(src).read_text(encoding="utf-8", errors="replace") if Path(src).exists() else src
                print_result(iocs(text))
            elif choice == "6":
                exif_report(ui.ask("dosya yolu"))
            elif choice == "7":
                print_result(epoch(ui.ask("unix veya tarih (bos = simdi)", allow_empty=True)))
            elif choice == "8":
                print_result(cidr(ui.ask("cidr (10.0.0.0/24)")))
            elif choice == "9":
                print_result(pw_strength(ui.ask("sifre")))
            elif choice == "10":
                value = ui.ask("girdi")
                recipe = ui.ask("recipe (or: b64d|hexe|md5)")
                print_result(chain(value, recipe))
            elif choice == "11":
                kind = ui.choose("tip", [("uuid", "uuid"), ("rand", "rastgele"), ("hex", "hex")])
                print_result(uuid_gen() if kind == "uuid" else rand_gen(ui.ask("uzunluk", "24"), kind))
            elif choice == "12":
                op = ui.choose("islem", [("reverse", "reverse"), ("leet", "leet"), ("stats", "istatistik"), ("upper", "upper"), ("lower", "lower")])
                print_result(run(op, ui.ask("metin")))
            ui.pause()
        except ui.Quit:
            return
