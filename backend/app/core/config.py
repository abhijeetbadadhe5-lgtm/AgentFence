"""AgentFence Configuration & Settings
"""
import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
DB_DIR = BASE_DIR / "data"
DB_DIR.mkdir(parents=True, exist_ok=True)
SQLITE_PATH = DB_DIR / "agentfence.db"

class Settings:
    PROJECT_NAME: str = "AgentFence"
    VERSION: str = "1.0.0"
    DESCRIPTION: str = "Delegation-Aware AI Agent Security Gateway for Model Context Protocol (MCP)"
    
    # Server Binding
    HOST: str = os.getenv("AGENTFENCE_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("AGENTFENCE_PORT", "8080"))
    # Debug is OFF unless explicitly enabled. Debug mode also permits the built-in development keys.
    DEBUG: bool = os.getenv("AGENTFENCE_DEBUG", "False").lower() == "true"

    # Security & Cryptography
    # The development keys below are public (they are in this repository). They are only accepted
    # when AGENTFENCE_DEBUG=true. Any other deployment must set its own keys.
    DEV_SECRET_KEY: str = "agentfence-dev-secret-key-32bytes-min-change-in-prod-xyz123"
    DEV_AUDIT_KEY: str = "agentfence-dev-audit-key-change-in-prod"
    SECRET_KEY: str = os.getenv("AGENTFENCE_SECRET_KEY", DEV_SECRET_KEY)
    AUDIT_HMAC_KEY: str = os.getenv("AGENTFENCE_AUDIT_KEY", DEV_AUDIT_KEY)
    CORS_ORIGINS: list = [
        o.strip() for o in os.getenv(
            "AGENTFENCE_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",") if o.strip()
    ]
    ALGORITHM: str = os.getenv("AGENTFENCE_ALGORITHM", "HS256")
    TOKEN_ISSUER: str = os.getenv("AGENTFENCE_ISSUER", "https://auth.agentfence.internal")
    DEFAULT_AUDIENCE: str = os.getenv("AGENTFENCE_AUDIENCE", "agentfence-gateway-v1")
    DEFAULT_TOKEN_EXPIRY_MINUTES: int = int(os.getenv("AGENTFENCE_TOKEN_EXPIRY", "60"))
    # Failed sign-ins allowed per client and account within the window before 429 responses.
    LOGIN_MAX_FAILURES: int = int(os.getenv("AGENTFENCE_LOGIN_MAX_FAILURES", "5"))
    LOGIN_WINDOW_SECONDS: int = int(os.getenv("AGENTFENCE_LOGIN_WINDOW_SECONDS", "900"))
    MAX_DELEGATION_DEPTH: int = int(os.getenv("AGENTFENCE_MAX_DEPTH", "3"))
    
    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite:///{SQLITE_PATH.as_posix()}")
    
    # MCP Gateway Settings
    UPSTREAM_MCP_HOST: str = os.getenv("UPSTREAM_MCP_HOST", "127.0.0.1")
    UPSTREAM_MCP_PORT: int = int(os.getenv("UPSTREAM_MCP_PORT", "8001"))
    UPSTREAM_ALLOWLIST: list = [
        "http://127.0.0.1:8001",
        "http://localhost:8001",
        "mock://sample-upstream-mcp"
    ]
    
    # Audit Integrity
    AUDIT_GENESIS_HASH: str = "0000000000000000000000000000000000000000000000000000000000000000"

settings = Settings()

if not settings.DEBUG:
    if settings.SECRET_KEY == Settings.DEV_SECRET_KEY or settings.AUDIT_HMAC_KEY == Settings.DEV_AUDIT_KEY:
        raise RuntimeError(
            "Refusing to start with the public development keys. Set AGENTFENCE_SECRET_KEY and "
            "AGENTFENCE_AUDIT_KEY, or set AGENTFENCE_DEBUG=true for local development only."
        )
    if len(settings.SECRET_KEY) < 32 or len(settings.AUDIT_HMAC_KEY) < 32:
        raise RuntimeError("AGENTFENCE_SECRET_KEY and AGENTFENCE_AUDIT_KEY must be at least 32 characters.")
