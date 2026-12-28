from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Casebook — Phishing, EDR & DFIR Case Workbench"
    env: str = "development"
    database_url: str = "sqlite:////tmp/casebook.db"
    cors_origins: str = (
        "http://localhost:3030,http://127.0.0.1:3030,"
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:8030,http://127.0.0.1:8030"
    )
    max_upload_mb: int = 5
    require_auth: bool = False
    api_keys_json: str = ""
    rate_limit_per_minute: int = 120

    model_config = SettingsConfigDict(env_prefix="CASEBOOK_", extra="ignore")


settings = Settings()
