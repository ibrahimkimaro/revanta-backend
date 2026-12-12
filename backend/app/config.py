from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://rovanta:rovanta_secure_pass@localhost:5432/rovanta_db"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str = "rovanta-jwt-dev-secret-change-in-production"
    chat_secret_key: str = "rovanta-chat-hmac-secret-change-in-production"
    realtime_chat_url: str = "http://localhost:4000"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    session_timeout_seconds: int = 86400  # 24 hours absolute session TTL

    # Real SMTP Email Configuration (Set SMTP_USERNAME / SMTP_PASSWORD in Render Environment Variables)
    smtp_enabled: bool = True
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_use_tls: bool = True
    smtp_verify_tls: bool = True
    smtp_allow_proxy_tls_fallback: bool = True
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_name: str = "Rovanta"
    smtp_from_email: str = ""
    app_public_url: str = "https://localhost"

    model_config = {"env_file": ".env", "extra": "ignore"}

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def async_database_url(self) -> str:
        """Normalize Render/Heroku postgres:// or postgresql:// URLs and sslmode for SQLAlchemy asyncpg."""
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://") and "+asyncpg" not in url:
            url = "postgresql+asyncpg://" + url[len("postgresql://"):]
        # asyncpg uses 'ssl=require' instead of libpq's 'sslmode=require'
        url = url.replace("sslmode=require", "ssl=require").replace("sslmode=prefer", "ssl=prefer")
        return url


settings = Settings()
