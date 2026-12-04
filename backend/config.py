
import os

from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

APP_NAME = "Hybrid Phishing Detection API"

APP_VERSION = "2.1.1"

HOST = "127.0.0.1"

PORT = 8000

MAX_URL_LENGTH = 8192

ENABLE_EXPLANATIONS = True

AUTOMATIC_BLOCKING_ENABLED = False


# ==========================================
# MODEL VERSION CONFIGURATION
# ==========================================

MODEL_DIRECTORIES = {

    "1.0": PROJECT_ROOT / "models",

    "2.0": PROJECT_ROOT / "models" / "v2",

    "2.1": PROJECT_ROOT / "models" / "v2_1"
}


MODEL_VERSION = os.getenv(
    "MODEL_VERSION",
    "2.1"
).strip()


if MODEL_VERSION not in MODEL_DIRECTORIES:

    raise ValueError(
        f"Unsupported MODEL_VERSION: {MODEL_VERSION}. "
        "Supported versions: 1.0, 2.0, 2.1"
    )


MODEL_DIRECTORY = MODEL_DIRECTORIES[
    MODEL_VERSION
]


# ==========================================
# THREAT INTELLIGENCE DATABASE
# ==========================================

THREAT_DATABASE = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "threat_database"
    / "threats.db"
)
