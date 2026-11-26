#!/usr/bin/env python3
"""
Malila Visionary Technically (MVT v2) — Reference Python SDK & CLI
© 2026 Lumina Bom Commits, Malila Visionary, Machermax Development. All Rights Reserved.

Supports:
- Universal file conversion for ALL file formats (.mvb/.mvx/.mvg/.mvd/.mva/.mvj/.mvt/.mvm + universal .mvf)
- Automatic, immutable Provenance Metadata, Rights Stamp & Tamper-Evident Audit Trail
- Dual-Key Signing: verify HMAC-SHA256 provenance WITHOUT decrypting the payload
- 48-byte Big-Endian MVT2 header (>4s4sBBHI16s16s)
- AES-256-GCM, ChaCha20-Poly1305, and standard-library XOR+HMAC fallback
- PBKDF2-HMAC-SHA256 (200,000 iterations) with per-file salt binding
- zlib metadata & payload compression
- Random-access header/metadata inspection & chunked stream reading
"""

from __future__ import annotations

import argparse
import base64
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import struct
import zlib

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


HEADER_STRUCT = struct.Struct(">4s4sBBHI16s16s")  # 48 bytes total
MAGIC_V2 = b"MVT2"

CIPHER_NONE = 0x00
CIPHER_AES_GCM = 0x01
CIPHER_CHACHA20 = 0x02
CIPHER_FALLBACK_XOR_HMAC = 0x09

FLAG_META_ZLIB = 0x01
FLAG_SIGNED = 0x02
FLAG_PAYLOAD_ZLIB = 0x04

LOCKED_PROVENANCE = {
    "vendor": "Malila Visionary Technically",
    "authors": "Lumina Bom Commits, Malila Visionary, Machermax Development",
    "copyright": "© 2026 Lumina Bom Commits, Malila Visionary, Machermax Development. All Rights Reserved.",
    "license": "All Rights Reserved — Proprietary Software",
}

TYPE_REGISTRY: dict[str, tuple[str, bytes]] = {
    ".epub": (".mvb", b"BOOK"),
    ".jpg": (".mvx", b"JPEG"),
    ".jpeg": (".mvx", b"JPEG"),
    ".png": (".mvg", b"PNG "),
    ".pdf": (".mvd", b"PDF "),
    ".zip": (".mva", b"ARCH"),
    ".json": (".mvj", b"JSON"),
    ".txt": (".mvt", b"TEXT"),
    ".md": (".mvt", b"TEXT"),
    ".csv": (".mvt", b"TEXT"),
    ".xml": (".mvt", b"TEXT"),
    ".html": (".mvt", b"TEXT"),
    ".py": (".mvt", b"TEXT"),
    ".ts": (".mvt", b"TEXT"),
    ".js": (".mvt", b"TEXT"),
    ".webp": (".mvg", b"WEBP"),
    ".gif": (".mvg", b"GIF "),
    ".svg": (".mvg", b"SVG "),
    ".mp3": (".mvm", b"MEDI"),
    ".wav": (".mvm", b"MEDI"),
    ".mp4": (".mvm", b"MEDI"),
    ".webm": (".mvm", b"MEDI"),
    ".tar": (".mva", b"ARCH"),
    ".gz": (".mva", b"ARCH"),
    ".7z": (".mva", b"ARCH"),
}

UNIVERSAL_FALLBACK: tuple[str, bytes] = (".mvf", b"FILE")


class MVTError(Exception):
    """General MVT container error."""


class MVTSecurityError(MVTError):
    """Raised on invalid passphrase, tampered bytes, or signature mismatch."""


def _derive_key_pbkdf2(
    passphrase: str,
    salt: bytes,
    length: int = 32,
    iterations: int = 200_000,
) -> bytes:
    if HAS_CRYPTO:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=iterations,
        )
        return kdf.derive(passphrase.encode("utf-8"))
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=length)


def _keystream_bytes(key: bytes, nonce: bytes, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:size])


def _build_immutable_provenance(type_code: bytes, sha256_hex: str) -> dict:
    now = datetime.now(timezone.utc)
    ymd = now.strftime("%Y%m%d")
    trimmed_code = type_code.decode("latin1").strip() or "FILE"
    return {
        "vendor": LOCKED_PROVENANCE["vendor"],
        "authors": LOCKED_PROVENANCE["authors"],
        "copyright": LOCKED_PROVENANCE["copyright"],
        "license": LOCKED_PROVENANCE["license"],
        "malila_id": f"MVT2-{trimmed_code}-{ymd}-{sha256_hex[:8].upper()}",
        "generated_at": now.isoformat().replace("+00:00", "Z"),
        "immutable": True,
    }


class MVTProcessor:
    """Pack, inspect, verify signatures, stream, and unpack MVT v2 files."""

    def __init__(
        self,
        default_cipher: str = "aes-gcm",
        signing_secret: str | bytes | None = None,
        chunk_size: int = 262_144,
    ) -> None:
        self.default_cipher = default_cipher.lower()
        self.signing_secret = (
            signing_secret.encode("utf-8") if isinstance(signing_secret, str) else signing_secret
        )
        self.chunk_size = chunk_size
        self._hooks: dict[str, list[Callable[[dict, bytes], bytes]]] = {}

    def register_hook(self, type_code: str, callback: Callable[[dict, bytes], bytes]) -> None:
        """Register a validation or transformation callback for a 4-byte Type Code."""
        key = type_code.ljust(4)[:4]
        self._hooks.setdefault(key, []).append(callback)

    def _run_hooks(self, type_code: bytes, metadata: dict, payload: bytes) -> bytes:
        key = type_code.decode("latin1")
        for fn in self._hooks.get(key, []):
            payload = fn(metadata, payload)
        return payload

    def _sign_package(self, header_bytes: bytes, meta_bytes: bytes, body_bytes: bytes) -> str | None:
        if not self.signing_secret:
            return None
        h = hmac.new(self.signing_secret, digestmod=hashlib.sha256)
        h.update(header_bytes)
        h.update(meta_bytes)
        h.update(hashlib.sha256(body_bytes).digest())
        return h.hexdigest()

    def _encrypt_payload(
        self,
        payload: bytes,
        password: str | None,
        cipher_mode: str,
        kdf_salt: bytes | None,
    ) -> tuple[int, bytes, bytes, bytes]:
        digest = hashlib.sha256(payload).digest()
        if not password:
            return CIPHER_NONE, os.urandom(16), digest[:16], payload

        mode = (cipher_mode or self.default_cipher).lower()
        salt = kdf_salt or os.urandom(16)
        key = _derive_key_pbkdf2(password, salt, length=32)

        if HAS_CRYPTO and mode in ("aes", "aes-gcm", "aes-256-gcm"):
            nonce = os.urandom(12)
            ct = AESGCM(key).encrypt(nonce, payload, None)
            return CIPHER_AES_GCM, nonce + salt[:4], ct[-16:], ct

        if HAS_CRYPTO and mode in ("chacha", "chacha20", "chacha20-poly1305"):
            nonce = os.urandom(12)
            ct = ChaCha20Poly1305(key).encrypt(nonce, payload, None)
            return CIPHER_CHACHA20, nonce + salt[:4], ct[-16:], ct

        nonce = os.urandom(16)
        ks = _keystream_bytes(key, nonce, len(payload))
        ct = bytes(a ^ b for a, b in zip(payload, ks))
        tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
        return CIPHER_FALLBACK_XOR_HMAC, nonce, tag, ct

    def _decrypt_payload(
        self,
        cipher_id: int,
        iv16: bytes,
        tag16: bytes,
        data: bytes,
        password: str | None,
        salt_for_kdf: bytes | None = None,
    ) -> bytes:
        if cipher_id == CIPHER_NONE:
            actual = hashlib.sha256(data).digest()
            if not hmac.compare_digest(actual[:16], tag16):
                raise MVTSecurityError("Payload SHA-256 prefix mismatch")
            return data

        if not password:
            raise MVTSecurityError("This MVT file is encrypted; a password is required")
        if not salt_for_kdf:
            raise MVTSecurityError("Missing KDF salt in metadata")

        key = _derive_key_pbkdf2(password, salt_for_kdf, length=32)

        if cipher_id in (CIPHER_AES_GCM, CIPHER_CHACHA20):
            if not HAS_CRYPTO:
                raise MVTError("Install 'cryptography' to decrypt AES-GCM / ChaCha20-Poly1305 files")
            nonce = iv16[:12]
            if len(data) < 16 or not hmac.compare_digest(data[-16:], tag16):
                raise MVTSecurityError("Authentication tag mismatch or wrong password")
            try:
                if cipher_id == CIPHER_AES_GCM:
                    return AESGCM(key).decrypt(nonce, data, None)
                return ChaCha20Poly1305(key).decrypt(nonce, data, None)
            except Exception as exc:
                raise MVTSecurityError("Decryption failed: invalid password or corrupted data") from exc

        if cipher_id == CIPHER_FALLBACK_XOR_HMAC:
            expected_tag = hmac.new(key, iv16 + data, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(expected_tag, tag16):
                raise MVTSecurityError("HMAC verification failed: wrong password or tampered file")
            ks = _keystream_bytes(key, iv16, len(data))
            return bytes(a ^ b for a, b in zip(data, ks))

        raise MVTError(f"Unsupported cipher ID: {cipher_id}")

    def pack(
        self,
        input_path: str | Path,
        output_path: str | Path | None = None,
        password: str | None = None,
        cipher: str | None = None,
        compress_payload: bool = False,
    ) -> Path:
        """Pack any file format into an MVT v2 container with automatic immutable provenance & audit trail."""
        src = Path(input_path)
        ext = src.suffix.lower()
        target_ext, type_code = TYPE_REGISTRY.get(ext, UNIVERSAL_FALLBACK)
        dst = Path(output_path) if output_path else src.with_suffix(target_ext)

        raw_payload = src.read_bytes()
        original_sha256 = hashlib.sha256(raw_payload).hexdigest()

        flags = 0
        payload_to_encrypt = raw_payload
        if compress_payload:
            payload_to_encrypt = zlib.compress(raw_payload, level=6)
            flags |= FLAG_PAYLOAD_ZLIB

        kdf_salt = os.urandom(16) if password else None
        kdf_salt_b64 = base64.b64encode(kdf_salt).decode("ascii") if kdf_salt else None
        effective_password = f"{password}:{kdf_salt_b64}" if (password and kdf_salt_b64) else None

        cipher_id, iv16, tag16, body_bytes = self._encrypt_payload(
            payload_to_encrypt,
            password=effective_password,
            cipher_mode=cipher or self.default_cipher,
            kdf_salt=kdf_salt,
        )

        provenance = _build_immutable_provenance(type_code, original_sha256)
        audit_entry = {
            "event": "PACK_SEALED",
            "spec_version": "2.0",
            "engine": "MVT2-PythonSDK",
            "cipher_id": cipher_id,
            "meta_zlib": True,
            "payload_zlib": bool(flags & FLAG_PAYLOAD_ZLIB),
            "original_sha256": original_sha256,
            "timestamp": provenance["generated_at"],
        }

        meta_dict: dict = {
            "format": "Malila Visionary Technically",
            "spec_version": "2.0",
            "type_code": type_code.decode("latin1").strip(),
            "original_filename": src.name,
            "original_extension": ext,
            "original_size": len(raw_payload),
            "sha256": original_sha256,
            "encrypted": cipher_id != CIPHER_NONE,
            "cipher_id": cipher_id,
            "provenance": provenance,
            "audit_trail": [audit_entry],
        }
        if kdf_salt_b64:
            meta_dict["kdf_salt_b64"] = kdf_salt_b64

        meta_raw = json.dumps(meta_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        use_meta_zlib = len(meta_raw) > 256
        audit_entry["meta_zlib"] = use_meta_zlib
        meta_raw = json.dumps(meta_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        if use_meta_zlib:
            meta_bytes = zlib.compress(meta_raw, level=6)
            flags |= FLAG_META_ZLIB
        else:
            meta_bytes = meta_raw

        canonical_meta_raw = json.dumps(
            meta_dict, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        prelim_header = HEADER_STRUCT.pack(
            MAGIC_V2, type_code, cipher_id, flags & ~FLAG_SIGNED, 0, len(canonical_meta_raw), iv16, tag16
        )

        sig = self._sign_package(prelim_header, canonical_meta_raw, body_bytes)
        if sig:
            flags |= FLAG_SIGNED
            meta_dict["signature_hmac_sha256"] = sig
            signed_meta_raw = json.dumps(meta_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            meta_bytes = zlib.compress(signed_meta_raw, level=6) if (flags & FLAG_META_ZLIB) else signed_meta_raw

        final_header = HEADER_STRUCT.pack(
            MAGIC_V2, type_code, cipher_id, flags, 0, len(meta_bytes), iv16, tag16
        )

        dst.write_bytes(final_header + meta_bytes + body_bytes)
        return dst

    def inspect(self, mvt_path: str | Path) -> dict:
        """Zero-Load Radar: read only the 48-byte header and metadata block via random access."""
        src = Path(mvt_path)
        with src.open("rb") as f:
            header_bytes = f.read(HEADER_STRUCT.size)
            if len(header_bytes) < HEADER_STRUCT.size:
                raise MVTError("Invalid MVT file: truncated header")
            magic, type_code, cipher_id, flags, _, meta_len, iv16, tag16 = HEADER_STRUCT.unpack(header_bytes)
            if magic != MAGIC_V2:
                raise MVTError("Invalid MVT2 magic bytes")
            meta_bytes = f.read(meta_len)
            if len(meta_bytes) < meta_len:
                raise MVTError("Corrupted MVT file: truncated metadata")

        meta_json_bytes = zlib.decompress(meta_bytes) if (flags & FLAG_META_ZLIB) else meta_bytes
        metadata = json.loads(meta_json_bytes.decode("utf-8"))
        return {
            "file": str(src),
            "type_code": type_code.decode("latin1").strip(),
            "cipher_id": cipher_id,
            "flags": flags,
            "metadata": metadata,
        }

    def verify_signature(self, mvt_path: str | Path) -> dict:
        """Dual-Key Verification: verify HMAC-SHA256 signature & provenance WITHOUT decrypting payload."""
        info = self.inspect(mvt_path)
        metadata = info["metadata"]
        cipher_id = info["cipher_id"]
        flags = info["flags"]

        if not (flags & FLAG_SIGNED):
            raise MVTSecurityError("File is not signed (FLAG_SIGNED is off)")
        if not self.signing_secret:
            raise MVTSecurityError("Signed MVT file requires signing_secret to verify")

        src = Path(mvt_path)
        with src.open("rb") as f:
            header_bytes = f.read(HEADER_STRUCT.size)
            _, type_code_bytes, _, _, _, meta_len, iv16, tag16 = HEADER_STRUCT.unpack(header_bytes)
            f.seek(HEADER_STRUCT.size + meta_len)
            body_bytes = f.read()

        claimed_sig = metadata.get("signature_hmac_sha256")
        meta_copy = dict(metadata)
        meta_copy.pop("signature_hmac_sha256", None)
        canonical_meta_raw = json.dumps(
            meta_copy, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        unsigned_header = HEADER_STRUCT.pack(
            MAGIC_V2,
            type_code_bytes,
            cipher_id,
            flags & ~FLAG_SIGNED,
            0,
            len(canonical_meta_raw),
            iv16,
            tag16,
        )
        expected_sig = self._sign_package(unsigned_header, canonical_meta_raw, body_bytes)
        if not claimed_sig or not expected_sig or not hmac.compare_digest(claimed_sig, expected_sig):
            raise MVTSecurityError("Signature verification failed: metadata or payload tampered")

        return {
            "file": str(src),
            "verified_signature": True,
            "provenance": metadata.get("provenance"),
            "audit_trail": metadata.get("audit_trail"),
        }

    def read_stream(self, mvt_path: str | Path, password: str | None = None) -> Iterator[bytes]:
        """Verify signatures, decrypt, run hooks, and yield payload in chunks."""
        info = self.inspect(mvt_path)
        metadata = info["metadata"]
        cipher_id = info["cipher_id"]
        flags = info["flags"]

        if flags & FLAG_SIGNED:
            self.verify_signature(mvt_path)

        src = Path(mvt_path)
        with src.open("rb") as f:
            header_bytes = f.read(HEADER_STRUCT.size)
            _, type_code_bytes, _, _, _, meta_len, iv16, tag16 = HEADER_STRUCT.unpack(header_bytes)
            f.seek(HEADER_STRUCT.size + meta_len)
            body_bytes = f.read()

        kdf_salt = base64.b64decode(metadata["kdf_salt_b64"]) if "kdf_salt_b64" in metadata else None
        effective_password = (
            f"{password}:{metadata['kdf_salt_b64']}" if (password and "kdf_salt_b64" in metadata) else password
        )

        payload = self._decrypt_payload(
            cipher_id=cipher_id,
            iv16=iv16,
            tag16=tag16,
            data=body_bytes,
            password=effective_password,
            salt_for_kdf=kdf_salt,
        )

        if flags & FLAG_PAYLOAD_ZLIB:
            payload = zlib.decompress(payload)

        expected_sha = metadata.get("sha256")
        if expected_sha and hashlib.sha256(payload).hexdigest() != expected_sha:
            raise MVTSecurityError("Original payload SHA-256 mismatch")

        payload = self._run_hooks(type_code_bytes, metadata, payload)

        for i in range(0, len(payload), self.chunk_size):
            yield payload[i : i + self.chunk_size]

    def unpack(
        self,
        mvt_path: str | Path,
        output_path: str | Path | None = None,
        password: str | None = None,
    ) -> dict:
        info = self.inspect(mvt_path)
        metadata = info["metadata"]
        src = Path(mvt_path)
        dst = Path(output_path) if output_path else src.with_suffix(metadata.get("original_extension", ".bin"))

        with dst.open("wb") as out_f:
            for chunk in self.read_stream(src, password=password):
                out_f.write(chunk)

        return {
            "output_path": str(dst),
            "type_code": info["type_code"],
            "verified": True,
            "metadata": metadata,
        }


def validate_json_hook(_meta: dict, data: bytes) -> bytes:
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, (dict, list)):
        raise MVTError("Invalid JSON root structure inside .mvj")
    return data


def _profiles_path() -> Path:
    return Path.home() / ".mvt_v2" / "profiles.json"


def _load_profiles() -> dict[str, dict]:
    p = _profiles_path()
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _save_profiles(data: dict[str, dict]) -> None:
    p = _profiles_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def _iter_files(directory: Path, recursive: bool) -> Iterator[Path]:
    iterator = directory.rglob("*") if recursive else directory.glob("*")
    for item in sorted(iterator):
        if item.is_file():
            yield item


def main() -> None:
    parser = argparse.ArgumentParser(description="Malila Visionary Technically (MVT v2) Desktop CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pack = sub.add_parser("pack", help="Pack any file format into MVT v2")
    p_pack.add_argument("input", help="Source file path")
    p_pack.add_argument("-o", "--output", help="Destination .mv* path")
    p_pack.add_argument("-p", "--password", help="Encryption passphrase")
    p_pack.add_argument("-c", "--cipher", default="aes-gcm", choices=["aes-gcm", "chacha20", "fallback"])
    p_pack.add_argument("-s", "--secret", help="HMAC-SHA256 Dual-Key signing secret")
    p_pack.add_argument("--profile", help="Local profile name from ~/.mvt_v2/profiles.json")
    p_pack.add_argument("--compress", action="store_true", help="Compress payload with zlib")

    p_bpack = sub.add_parser("batch-pack", help="Pack all files in a folder to MVT v2 containers")
    p_bpack.add_argument("input_dir", help="Source directory path")
    p_bpack.add_argument("-o", "--output-dir", required=True, help="Output directory for .mv* files")
    p_bpack.add_argument("-p", "--password", help="Encryption passphrase")
    p_bpack.add_argument("-c", "--cipher", default="aes-gcm", choices=["aes-gcm", "chacha20", "fallback"])
    p_bpack.add_argument("-s", "--secret", help="HMAC-SHA256 Dual-Key signing secret")
    p_bpack.add_argument("--profile", help="Local profile name")
    p_bpack.add_argument("--compress", action="store_true", help="Compress payload with zlib")
    p_bpack.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories")

    p_inspect = sub.add_parser("inspect", help="Zero-load inspect header, audit trail, and provenance")
    p_inspect.add_argument("input", help="MVT v2 file path")

    p_verify = sub.add_parser("verify-sig", help="Verify Dual-Key HMAC signature without decrypting")
    p_verify.add_argument("input", help="MVT v2 file path")
    p_verify.add_argument("-s", "--secret", required=True, help="HMAC-SHA256 signing secret")

    p_bverify = sub.add_parser("batch-verify", help="Audit a folder of MVT v2 containers and export JSON report")
    p_bverify.add_argument("input_dir", help="Directory containing .mv* files")
    p_bverify.add_argument("-s", "--secret", help="HMAC-SHA256 Dual-Key signing secret")
    p_bverify.add_argument("-r", "--recursive", action="store_true", help="Recurse into subdirectories")
    p_bverify.add_argument("--report", help="Optional output path for JSON audit report")

    p_unpack = sub.add_parser("unpack", help="Verify, decrypt, and restore original file")
    p_unpack.add_argument("input", help="MVT v2 file path")
    p_unpack.add_argument("-o", "--output", help="Restored file output path")
    p_unpack.add_argument("-p", "--password", help="Decryption passphrase")
    p_unpack.add_argument("-s", "--secret", help="HMAC-SHA256 signing secret")

    p_prof = sub.add_parser("profile", help="Manage local MVT v2 desktop profiles (no plaintext secrets stored)")
    prof_sub = p_prof.add_subparsers(dest="profile_cmd", required=True)
    prof_set = prof_sub.add_parser("set", help="Save a named profile")
    prof_set.add_argument("name", help="Profile identifier")
    prof_set.add_argument("--cipher", default="aes-gcm", choices=["aes-gcm", "chacha20", "fallback"])
    prof_set.add_argument("--compress", action="store_true", help="Default zlib payload compression")
    prof_set.add_argument("--secret-env", default="MVT_SIGNING_SECRET", help="Env var holding signing secret")
    prof_sub.add_parser("list", help="List saved desktop profiles")

    args = parser.parse_args()

    def _resolve_profile(profile_name: str | None, cipher: str, secret: str | None, compress: bool) -> tuple[str, str | None, bool]:
        if not profile_name:
            return cipher, secret, compress
        profiles = _load_profiles()
        if profile_name not in profiles:
            raise MVTError(f"Profile '{profile_name}' not found in {_profiles_path()}")
        cfg = profiles[profile_name]
        resolved_secret = secret or os.environ.get(cfg.get("secret_env", ""), "") or None
        return cfg.get("cipher", cipher), resolved_secret, bool(compress or cfg.get("compress", False))

    if args.command == "pack":
        cipher, secret, compress = _resolve_profile(args.profile, args.cipher, args.secret, args.compress)
        proc = MVTProcessor(default_cipher=cipher, signing_secret=secret)
        out = proc.pack(args.input, args.output, password=args.password, compress_payload=compress)
        print(f"Packed: {out}")
    elif args.command == "batch-pack":
        cipher, secret, compress = _resolve_profile(args.profile, args.cipher, args.secret, args.compress)
        proc = MVTProcessor(default_cipher=cipher, signing_secret=secret)
        src_root = Path(args.input_dir)
        out_root = Path(args.output_dir)
        results = []
        for src_file in _iter_files(src_root, args.recursive):
            rel = src_file.relative_to(src_root)
            target_ext, _ = TYPE_REGISTRY.get(src_file.suffix.lower(), UNIVERSAL_FALLBACK)
            dst_file = (out_root / rel).with_suffix(target_ext)
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            packed = proc.pack(src_file, dst_file, password=args.password, compress_payload=compress)
            results.append({"source": str(src_file), "output": str(packed)})
        print(json.dumps({"count": len(results), "packed": results}, indent=2, ensure_ascii=False))
    elif args.command == "inspect":
        proc = MVTProcessor()
        print(json.dumps(proc.inspect(args.input), indent=2, ensure_ascii=False))
    elif args.command == "verify-sig":
        proc = MVTProcessor(signing_secret=args.secret)
        print(json.dumps(proc.verify_signature(args.input), indent=2, ensure_ascii=False))
    elif args.command == "batch-verify":
        proc = MVTProcessor(signing_secret=args.secret)
        mvt_exts = {".mvb", ".mvx", ".mvg", ".mvd", ".mva", ".mvj", ".mvt", ".mvm", ".mvf"}
        audit_rows = []
        for fpath in _iter_files(Path(args.input_dir), args.recursive):
            if fpath.suffix.lower() not in mvt_exts:
                continue
            try:
                info = proc.inspect(fpath)
                sig_ok = None
                if info["flags"] & FLAG_SIGNED:
                    proc.verify_signature(fpath)
                    sig_ok = True
                audit_rows.append({
                    "file": str(fpath),
                    "status": "passed",
                    "type_code": info["type_code"],
                    "malila_id": info["metadata"].get("provenance", {}).get("malila_id"),
                    "signature_verified": sig_ok,
                })
            except Exception as exc:
                audit_rows.append({"file": str(fpath), "status": "failed", "error": str(exc)})
        report_obj = {
            "spec_version": "2.0",
            "total": len(audit_rows),
            "passed": sum(1 for r in audit_rows if r["status"] == "passed"),
            "failed": sum(1 for r in audit_rows if r["status"] == "failed"),
            "results": audit_rows,
        }
        if args.report:
            Path(args.report).write_text(json.dumps(report_obj, indent=2, ensure_ascii=False), encoding="utf-8")
        print(json.dumps(report_obj, indent=2, ensure_ascii=False))
    elif args.command == "unpack":
        proc = MVTProcessor(signing_secret=args.secret)
        proc.register_hook("JSON", validate_json_hook)
        res = proc.unpack(args.input, args.output, password=args.password)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.command == "profile":
        profiles = _load_profiles()
        if args.profile_cmd == "set":
            profiles[args.name] = {
                "cipher": args.cipher,
                "compress": bool(args.compress),
                "secret_env": args.secret_env,
            }
            _save_profiles(profiles)
            print(json.dumps({"saved": args.name, "path": str(_profiles_path())}, indent=2))
        elif args.profile_cmd == "list":
            print(json.dumps(profiles, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
