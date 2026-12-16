import os
import time
from pydantic_settings import BaseSettings
from dotenv import load_dotenv

load_dotenv()

def get_mobsf_key():
    secret_path = os.getenv("MOBSF_SECRET_PATH", "/home/mobsf/.MobSF/secret")
    
    # Wait up to 60 seconds for MobSF to generate key
    for attempt in range(12):
        try:
            if os.path.exists(secret_path):
                with open(secret_path, "r") as f:
                    key = f.read().strip()
                if key:
                    print(f"[CONFIG] MobSF API key loaded from {secret_path}")
                    return key
        except Exception as e:
            print(f"[CONFIG] Attempt {attempt+1}: waiting for MobSF key... {e}")
        time.sleep(5)

    # Fallback to env variable
    fallback = os.getenv("MOBSF_API_KEY", "")
    if fallback:
        print("[CONFIG] Using MOBSF_API_KEY from environment")
        return fallback

    raise RuntimeError("Could not load MobSF API key from secret file or environment")

class Settings(BaseSettings):
    MOBSF_URL      : str = os.getenv("MOBSF_URL", "http://localhost:8000")
    OPENAI_API_KEY : str = os.getenv("OPENAI_API_KEY", "")
    VT_API_KEY     : str = os.getenv("VT_API_KEY", "")
    UPLOAD_DIR     : str = "uploads"
    REPORTS_DIR    : str = "reports"
    MOBSF_API_KEY  : str = ""

    class Config:
        env_file = ".env"

# Load settings then inject auto-fetched MobSF key
settings = Settings()
settings.MOBSF_API_KEY = get_mobsf_key()