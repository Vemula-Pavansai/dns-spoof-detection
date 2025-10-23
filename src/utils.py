import os
import logging
from dotenv import load_dotenv

load_dotenv()

def get_env(key, default=None):
    return os.environ.get(key, default)

def setup_logger(name="dns_spoof", level=logging.INFO):
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        fmt = "%(asctime)s %(levelname)s %(name)s: %(message)s"
        handler.setFormatter(logging.Formatter(fmt))
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger

LOGGER = setup_logger()
TRUSTED_RESOLVERS = [ip.strip() for ip in get_env("TRUSTED_RESOLVERS", "1.1.1.1,8.8.8.8").split(",") if ip.strip()]
VALIDATING_RESOLVER = get_env("VALIDATING_RESOLVER", "")
SQLITE_DB = get_env("SQLITE_DB", "events.db")
