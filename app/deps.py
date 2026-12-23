"""Builds the shared AuthService from the environment (overridable for tests)."""

import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet

from app.service import AuthService

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
_service: AuthService | None = None


def load_key() -> bytes:
    """MFA_ENCRYPTION_KEY wins. Otherwise a key file is created once with owner-only permissions (dev use)."""
    env_key = os.getenv("MFA_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode()
    path = Path(os.getenv("MFA_KEY_PATH", DATA_DIR / "secret.key"))
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb") as handle:
            handle.write(Fernet.generate_key())
    return path.read_bytes().strip()


def get_service() -> AuthService:
    global _service
    if _service is None:
        _service = AuthService(os.getenv("MFA_DB_PATH", DATA_DIR / "auth.db"), load_key())
    return _service


def reset_service(service: AuthService | None = None) -> None:
    global _service
    _service = service
