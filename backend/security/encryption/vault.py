from __future__ import annotations

import base64
import hashlib
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class VaultKeyManager:
    """
    Provides the AES-256 vault master key protected by Windows DPAPI, an OS keyring,
    or an explicit environment variable. Never silently falls back to unencrypted key storage.
    """

    def __init__(self, key_file: Path, env_key_var: str = "PENTEST_MEMORY_VAULT_KEY") -> None:
        self.key_file = key_file
        self.env_key_var = env_key_var
        self._cached_key: bytes | None = None

    def get_key(self) -> bytes:
        if self._cached_key is not None:
            return self._cached_key

        env_val = os.environ.get(self.env_key_var)
        if env_val:
            raw = base64.urlsafe_b64decode(env_val.encode("ascii"))
            if len(raw) != 32:
                raise ValueError("Vault key in environment must decode to 32 bytes")
            self._cached_key = raw
            return raw

        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        if self.key_file.exists():
            stored = self.key_file.read_bytes()
            raw = self._unprotect_bytes(stored)
            if len(raw) != 32:
                raise ValueError("Stored vault key has invalid length")
            self._cached_key = raw
            return raw

        raw = secrets.token_bytes(32)
        protected = self._protect_bytes(raw)
        self.key_file.write_bytes(protected)
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass
        self._cached_key = raw
        return raw

    def _protect_bytes(self, data: bytes) -> bytes:
        if os.name == "nt":
            try:
                return b"DPAPI1:" + _win_dpapi_protect(data)
            except Exception as exc:
                raise RuntimeError(
                    "Windows DPAPI key protection failed; refusing to store an unprotected vault key."
                ) from exc

        # Non-Windows: try OS keyring if installed, otherwise require explicit env key or opt-in
        try:
            import keyring  # type: ignore[import-not-found]

            b64_key = base64.urlsafe_b64encode(data).decode("ascii")
            keyring.set_password("pentest-memory", "vault-master-key", b64_key)
            return b"KEYRING1:pentest-memory:vault-master-key"
        except Exception as exc:
            if os.environ.get("PENTEST_MEMORY_ALLOW_FILE_KEY") == "1":
                return b"RAWB64:" + base64.urlsafe_b64encode(data)
            raise RuntimeError(
                "No OS credential store available on non-Windows platform. "
                "Provide PENTEST_MEMORY_VAULT_KEY or set PENTEST_MEMORY_ALLOW_FILE_KEY=1 explicitly."
            ) from exc

    def _unprotect_bytes(self, blob: bytes) -> bytes:
        if blob.startswith(b"DPAPI1:"):
            return _win_dpapi_unprotect(blob[len(b"DPAPI1:") :])
        if blob.startswith(b"KEYRING1:"):
            import keyring  # type: ignore[import-not-found]

            val = keyring.get_password("pentest-memory", "vault-master-key")
            if not val:
                raise RuntimeError("Vault key missing from OS keyring.")
            return base64.urlsafe_b64decode(val.encode("ascii"))
        if blob.startswith(b"RAWB64:"):
            if os.name == "nt" and os.environ.get("PENTEST_MEMORY_ALLOW_FILE_KEY") != "1":
                raise RuntimeError(
                    "Refusing unencrypted RAWB64 vault key on Windows without explicit override."
                )
            return base64.urlsafe_b64decode(blob[len(b"RAWB64:") :])
        raise ValueError("Unrecognized vault key format")


def _win_dpapi_protect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob), "PentestMemoryVault", None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _win_dpapi_unprotect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_byte)))
    out_blob = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


class EncryptedVault:
    """Stores and retrieves evidence artefacts encrypted with AES-256-GCM."""

    MAGIC = b"PMV1"

    def __init__(self, vault_dir: Path, key_manager: VaultKeyManager) -> None:
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.key_manager = key_manager

    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def encrypt_secret_string(self, plaintext: str, *, context: str = "app_secret") -> str:
        if not plaintext:
            return ""
        nonce = os.urandom(12)
        aesgcm = AESGCM(self.key_manager.get_key())
        ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
        return "PMSEC1:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def decrypt_secret_string(self, token: str, *, context: str = "app_secret") -> str:
        if not token:
            return ""
        if not token.startswith("PMSEC1:"):
            raise ValueError("Invalid encrypted secret format")
        raw = base64.urlsafe_b64decode(token[len("PMSEC1:") :].encode("ascii"))
        if len(raw) < 13:
            raise ValueError("Corrupted encrypted secret")
        nonce, ct = raw[:12], raw[12:]
        aesgcm = AESGCM(self.key_manager.get_key())
        return aesgcm.decrypt(nonce, ct, context.encode("utf-8")).decode("utf-8")

    def _resolve_vault_path(self, vault_ref: str) -> Path:
        candidate = (self.vault_dir / vault_ref).resolve()
        root = self.vault_dir.resolve()
        if not str(candidate).startswith(str(root) + os.sep) and candidate != root:
            raise ValueError("Invalid vault reference path")
        return candidate

    def store_encrypted(self, engagement_id: str, evidence_id: str, data: bytes, suffix: str = ".bin") -> tuple[str, str]:
        safe_eng = "".join(c for c in engagement_id if c.isalnum() or c in ("-", "_"))
        safe_ev = "".join(c for c in evidence_id if c.isalnum() or c in ("-", "_"))
        rel_ref = f"{safe_eng}/{safe_ev}{suffix}.enc"
        dest = self._resolve_vault_path(rel_ref)
        dest.parent.mkdir(parents=True, exist_ok=True)

        digest = self.sha256_bytes(data)
        key = self.key_manager.get_key()
        nonce = os.urandom(12)
        aesgcm = AESGCM(key)
        aad = f"{safe_eng}:{safe_ev}".encode("utf-8")
        ciphertext = aesgcm.encrypt(nonce, data, aad)

        tmp_path = dest.with_suffix(".tmp")
        tmp_path.write_bytes(self.MAGIC + nonce + ciphertext)
        tmp_path.replace(dest)
        return rel_ref, digest

    def read_decrypted(self, engagement_id: str, evidence_id: str, vault_ref: str) -> bytes:
        safe_eng = "".join(c for c in engagement_id if c.isalnum() or c in ("-", "_"))
        safe_ev = "".join(c for c in evidence_id if c.isalnum() or c in ("-", "_"))
        path = self._resolve_vault_path(vault_ref)
        blob = path.read_bytes()
        if not blob.startswith(self.MAGIC) or len(blob) < 17:
            raise ValueError("Corrupted or invalid encrypted vault blob")
        nonce = blob[4:16]
        ciphertext = blob[16:]
        aesgcm = AESGCM(self.key_manager.get_key())
        aad = f"{safe_eng}:{safe_ev}".encode("utf-8")
        return aesgcm.decrypt(nonce, ciphertext, aad)

    def delete_blob(self, vault_ref: str) -> None:
        path = self._resolve_vault_path(vault_ref)
        if path.exists():
            path.unlink()
