"""cPanel entry point. Keep this application directory outside the web document root."""
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
PRIVATE = ROOT / "private"
os.environ["CRM_PRODUCTION"] = "1"
os.environ["CRM_DATA_DIR"] = str(PRIVATE)
os.environ["CRM_TRUSTED_HOSTS"] = "coldcallstudio.enlau.dev"
os.environ["CRM_SECRET_KEY"] = (PRIVATE / "session.key").read_text().strip()
os.environ["TZ"] = "Europe/Bucharest"
if hasattr(time, "tzset"):
    time.tzset()

from app import app as application
