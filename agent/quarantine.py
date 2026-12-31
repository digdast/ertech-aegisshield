"""AES-256-GCM encrypted quarantine vault for ERTech AegisShield endpoint agent."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class QuarantineVault:
    """Encrypts quarantined files so threats can never execute accidentally."""

    def __init__(self, vault_dir: Path) -> None:
        self.vault_dir = Path(vault_dir)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.vault_dir / ".vault.key"
        self.key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        if self.key_file.exists():
            raw = self.key_file.read_bytes()
            if len(raw) == 32:
                return raw
        key = AESGCM.generate_key(bit_length=256)
        self.key_file.write_bytes(key)
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass
        return key

    def quarantine_file(self, src_path: str | Path, reason: str = "Threat detected") -> dict[str, Any]:
        src = Path(src_path)
        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"File not found: {src}")

        data = src.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        vault_id = f"q_{uuid.uuid4().hex[:16]}"
        nonce = secrets.token_bytes(12)
        aesgcm = AESGCM(self.key)
        ct = aesgcm.encrypt(nonce, data, sha256.encode("ascii"))

        blob_path = self.vault_dir / f"{vault_id}.aegisq"
        meta_path = self.vault_dir / f"{vault_id}.json"
        blob_path.write_bytes(nonce + ct)
        meta = {
            "vault_id": vault_id,
            "original_path": str(src.resolve()),
            "sha256": sha256,
            "size_bytes": len(data),
            "reason": reason,
            "status": "quarantined",
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

        # Safely remove original file
        src.unlink(missing_ok=True)
        return meta

    def restore_file(self, vault_id: str, dest_override: str | Path | None = None) -> dict[str, Any]:
        meta_path = self.vault_dir / f"{vault_id}.json"
        blob_path = self.vault_dir / f"{vault_id}.aegisq"
        if not meta_path.exists() or not blob_path.exists():
            raise FileNotFoundError(f"Quarantine item not found: {vault_id}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        raw = blob_path.read_bytes()
        nonce, ct = raw[:12], raw[12:]
        aesgcm = AESGCM(self.key)
        data = aesgcm.decrypt(nonce, ct, meta["sha256"].encode("ascii"))
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != meta["sha256"]:
            raise ValueError("Integrity check failed during quarantine restore")

        dest = Path(dest_override) if dest_override else Path(meta["original_path"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)

        blob_path.unlink(missing_ok=True)
        meta["status"] = "restored"
        meta["restored_at"] = datetime.now(timezone.utc).isoformat()
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def shred_file(self, vault_id: str) -> dict[str, Any]:
        meta_path = self.vault_dir / f"{vault_id}.json"
        blob_path = self.vault_dir / f"{vault_id}.aegisq"
        if not meta_path.exists():
            raise FileNotFoundError(f"Quarantine item not found: {vault_id}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if blob_path.exists():
            size = blob_path.stat().st_size
            with blob_path.open("r+b") as fh:
                fh.write(secrets.token_bytes(min(size, 1024 * 1024)))
                fh.flush()
            blob_path.unlink(missing_ok=True)
        meta["status"] = "deleted"
        meta["deleted_at"] = datetime.now(timezone.utc).isoformat()
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def list_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for mp in sorted(self.vault_dir.glob("q_*.json"), reverse=True):
            try:
                items.append(json.loads(mp.read_text(encoding="utf-8")))
            except Exception:
                continue
        return items
