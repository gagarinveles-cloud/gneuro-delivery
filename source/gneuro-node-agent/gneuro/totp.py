import base64
import hashlib
import hmac
import struct
import time

DIGITS = 6
PERIOD = 30


def b32decode(secret):
    """Декодирует base32-секрет TOTP, игнорируя пробелы и регистр."""
    cleaned = "".join(str(secret).split()).upper()
    pad = (-len(cleaned)) % 8
    cleaned += "=" * pad
    return base64.b32decode(cleaned, casefold=True)


def hotp(key, counter, digits=DIGITS):
    msg = struct.pack(">Q", int(counter))
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret, at_time=None, digits=DIGITS, period=PERIOD):
    """Код TOTP (RFC 6238) для момента at_time (по умолчанию — сейчас)."""
    key = b32decode(secret)
    now = int(at_time if at_time is not None else time.time())
    return hotp(key, now // period, digits=digits)


def verify(secret, code, at_time=None, window=1):
    """Проверяет код с допуском ±window шагов."""
    now = int(at_time if at_time is not None else time.time())
    step = now // PERIOD
    candidate = str(code).strip()
    for delta in range(-window, window + 1):
        if hmac.compare_digest(totp(secret, (step + delta) * PERIOD), candidate):
            return True
    return False
