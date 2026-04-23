from __future__ import annotations

import logging
import os
from pathlib import Path

import aiohttp
import requests

LOGGER = logging.getLogger(__name__)

_DOTENV_LOADED = False


def _load_dotenv_if_present() -> None:
    """Load key=value pairs from a local .env file if present.

    This keeps v2 scripts usable via `python master.py` without requiring
    the user to manually `export` vars or install extra dependencies.
    Existing process env vars always win.
    """

    global _DOTENV_LOADED
    if _DOTENV_LOADED:
        return
    _DOTENV_LOADED = True

    base_dir = Path(__file__).resolve().parent
    env_path = base_dir / ".env"
    if not env_path.exists():
        example_path = base_dir / ".env.example"
        if example_path.exists():
            env_path = example_path
            LOGGER.warning("Using %s for environment variables; consider copying it to .env", env_path.name)
        else:
            return

    try:
        for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError as exc:
        LOGGER.debug("Failed to read .env file: %s", exc)


def _get_telegram_config() -> tuple[str, str, bool, str]:
    _load_dotenv_if_present()
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    disable = os.getenv("TELEGRAM_DISABLE_NOTIFICATIONS", "false").lower() == "true"
    parse_mode = os.getenv("TELEGRAM_PARSE_MODE", "").strip()
    return token, chat_id, disable, parse_mode


def telegram_is_enabled() -> bool:
    token, chat_id, disable, _parse_mode = _get_telegram_config()
    return bool(token and chat_id and not disable)


def _telegram_api_url() -> str:
    token, _chat_id, _disable, _parse_mode = _get_telegram_config()
    return f"https://api.telegram.org/bot{token}/sendMessage"


def send_telegram_message_sync(text: str, timeout: tuple[float, float] = (5, 10)) -> bool:
    if not telegram_is_enabled():
        token, chat_id, disable, _parse_mode = _get_telegram_config()
        LOGGER.debug(
            "Telegram disabled or not configured (token=%s, chat_id=%s, disabled_flag=%s)",
            bool(token),
            bool(chat_id),
            disable,
        )
        return False

    _token, chat_id, _disable, parse_mode = _get_telegram_config()
    payload = {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode

    try:
        response = requests.post(_telegram_api_url(), json=payload, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        return bool(data.get("ok"))
    except (requests.RequestException, ValueError, TypeError) as exc:
        LOGGER.warning("Telegram sync notification failed: %s", exc)
        return False


async def send_telegram_message_async(text: str, timeout_total: float = 10.0) -> bool:
    if not telegram_is_enabled():
        token, chat_id, disable, _parse_mode = _get_telegram_config()
        LOGGER.debug(
            "Telegram disabled or not configured (token=%s, chat_id=%s, disabled_flag=%s)",
            bool(token),
            bool(chat_id),
            disable,
        )
        return False

    _token, chat_id, _disable, parse_mode = _get_telegram_config()
    payload = {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode

    try:
        timeout = aiohttp.ClientTimeout(total=timeout_total)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(_telegram_api_url(), json=payload) as response:
                if response.status != 200:
                    body = await response.text(errors="ignore")
                    LOGGER.warning("Telegram API returned HTTP %s: %s", response.status, body[:500])
                    return False
                data = await response.json(content_type=None)
                ok = bool(data.get("ok"))
                if not ok:
                    LOGGER.warning("Telegram API returned ok=false: %s", str(data)[:500])
                return ok
    except (aiohttp.ClientError, ValueError, TypeError) as exc:
        LOGGER.warning("Telegram async notification failed: %s", exc)
        return False
