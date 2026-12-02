"""Configuration management for CYBERSHIELD AI."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(env_path: Path) -> None:
    """Lightweight .env loader requiring no third-party dependencies."""
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


BASE_DIR = Path(__file__).resolve().parent.parent
_load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    """Runtime settings loaded from environment variables."""

    gemini_api_key: str = os.environ.get("GEMINI_API_KEY", "")
    gemini_model: str = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
    database_url: str = os.environ.get("DATABASE_URL", "")
    sqlite_path: Path = Path(
        os.environ.get("CYBERSHIELD_DB_PATH", str(BASE_DIR / "cybershield.db"))
    )
    host: str = os.environ.get("CYBERSHIELD_HOST", "127.0.0.1")
    port: int = int(os.environ.get("CYBERSHIELD_PORT", "8000"))

    @property
    def gemini_enabled(self) -> bool:
        return bool(self.gemini_api_key.strip())


settings = Settings()
