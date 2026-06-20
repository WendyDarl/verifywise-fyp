import os
from datetime import timedelta

class Config:
    SECRET_KEY = os.environ.get("VW_SECRET_KEY", "CHANGE_ME_TO_A_LONG_RANDOM_SECRET")

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False
    PERMANENT_SESSION_LIFETIME = timedelta(days=7)

    DB_PATH = os.environ.get("VW_DB_PATH", "vwise.db")