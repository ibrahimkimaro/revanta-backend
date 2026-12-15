from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://rovanta:rovanta_secure_pass@localhost:5432/rovanta_db"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str = "rovanta-jwt-dev-secret-change-in-production"
    chat_secret_key: str = "rovanta-chat-hmac-secret-change-in-production"
    realtime_chat_url: str = "http://localhost:4000"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    session_timeout_seconds: int = 86400  # 24 hours absolute session TTL
    cookie_secure: bool = False
    remember_cookie_ttl_seconds: int = 2592000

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
    app_public_url: str = "http://localhost:3000"

    # Account verification SMS (Africa's Talking)
    sms_provider: str = ""
    sms_africas_talking_username: str = ""
    sms_africas_talking_api_key: str = ""
    sms_africas_talking_sender_id: str = ""
    sms_africas_talking_base_url: str = "https://api.africastalking.com"

    # File storage uses local disk for development and Cloudflare R2 in production.
    storage_backend: str = "local"
    storage_local_root: str = "/app"
    r2_account_id: str = ""
    r2_access_key_id: str = ""
    r2_secret_access_key: str = ""
    r2_public_bucket: str = "rovanta-public-media"
    r2_private_bucket: str = "rovanta-private-files"
    r2_public_base_url: str = ""

    # ROVANTA Multi-Provider AI Engine (auto | ollama | huggingface | gemini)
    ai_provider: str = "auto"
    gemini_api_key: str = Field(
        "",
        validation_alias=AliasChoices("GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GEMINI_API_KEY"),
    )
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    huggingface_api_token: str = Field(
        "",
        validation_alias=AliasChoices("HUGGINGFACE_API_TOKEN", "HF_API_TOKEN", "HF_TOKEN"),
    )
    huggingface_model: str = "Qwen/Qwen2.5-72B-Instruct"
    huggingface_base_url: str = "https://router.huggingface.co/v1"
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "qwen2.5:7b"
    ai_max_tokens: int = 512
    ai_timeout_seconds: int = 90

    # Map & Routing Provider Adapter (osm_graphhopper | google_maps)
    map_provider: str = "osm_graphhopper"
    graphhopper_api_key: str = ""
    graphhopper_base_url: str = "https://graphhopper.com/api/1"
    nominatim_base_url: str = "https://nominatim.openstreetmap.org"
    osrm_base_url: str = "https://router.project-osrm.org"

    model_config = {"env_file": ".env", "extra": "ignore", "case_sensitive": False}

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def async_database_url(self) -> str:
        """Normalize Render postgres:// or postgresql:// URLs and sslmode for SQLAlchemy asyncpg."""
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://") and "+asyncpg" not in url:
            url = "postgresql+asyncpg://" + url[len("postgresql://"):]
        # asyncpg uses 'ssl=require' instead of libpq's 'sslmode=require'
        url = url.replace("sslmode=require", "ssl=require").replace("sslmode=prefer", "ssl=prefer")
        return url


settings = Settings()
