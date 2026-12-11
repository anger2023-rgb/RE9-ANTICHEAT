"""Pure helpers. No device scanning or claims of cheat-free status."""
import hashlib
import re
from pathlib import PurePath

MAX_BYTES = 1024 * 1024
EXTENSIONS = {'.cfg', '.ini', '.txt', '.json'}


def valid_uid(value: str) -> bool:
    return re.fullmatch(r'[0-9]{5,20}', value) is not None


def parse_hashes(value: str) -> set[str]:
    hashes = {part.strip().lower() for part in value.split(',') if part.strip()}
    if any(not re.fullmatch(r'[0-9a-f]{64}', h) for h in hashes):
        raise ValueError('KNOWN_SHA256 must contain comma-separated SHA-256 values')
    return hashes


def inspect_file(name: str, data: bytes, known: set[str]) -> tuple[str, str, bool]:
    suffix = PurePath(name).suffix.lower()
    if suffix not in EXTENSIONS or not 0 < len(data) <= MAX_BYTES:
        raise ValueError('Допустимы CFG, INI, TXT, JSON размером до 1 МБ.')
    # Never execute, unpack or parse submitted files. Only hash bytes.
    digest = hashlib.sha256(data).hexdigest()
    return suffix, digest, digest in known
