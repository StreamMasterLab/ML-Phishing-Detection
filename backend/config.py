from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

APP_NAME = "Hybrid Phishing Detection API"

APP_VERSION = "1.0.0"

HOST = "127.0.0.1"

PORT = 8000

MAX_URL_LENGTH = 8192

ENABLE_EXPLANATIONS = True

AUTOMATIC_BLOCKING_ENABLED = False

MODEL_DIRECTORY = PROJECT_ROOT / "models"

THREAT_DATABASE = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "threat_database"
    / "threats.db"
)