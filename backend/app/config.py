import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    org_name: str = os.getenv("ORG_NAME", "Meridian Group")
    report_address: str = os.getenv("REPORT_ADDRESS", "suspicious@meridian.example")
    app_name: str = os.getenv("APP_NAME", "Suspicious")
    app_version: str = os.getenv("APP_VERSION", "2.4.0")
    secret_key: str = os.getenv("SECRET_KEY", "dev-suspicious-secret-key-change-me")
    database_url: str = os.getenv("DATABASE_URL", f"sqlite:///{(BASE_DIR / 'suspicious.db').as_posix()}")
    cors_origins: tuple[str, ...] = tuple(
        o.strip()
        for o in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
        if o.strip()
    )
    vt_api_key: str = os.getenv("VT_API_KEY", "")
    abuseipdb_api_key: str = os.getenv("ABUSEIPDB_API_KEY", "")
    llm_api_key: str = os.getenv("LLM_API_KEY", "")
    imap_enabled: bool = os.getenv("IMAP_ENABLED", "false").lower() == "true"
    imap_host: str = os.getenv("IMAP_HOST", "")
    imap_port: int = int(os.getenv("IMAP_PORT", "993"))
    imap_user: str = os.getenv("IMAP_USER", "")
    imap_password: str = os.getenv("IMAP_PASSWORD", "")


settings = Settings()
