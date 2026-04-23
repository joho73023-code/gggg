from __future__ import annotations

import ipaddress
import logging
import os
from typing import Iterable

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from celery_config import app
from notifications import send_telegram_message_sync, telegram_is_enabled

LOGGER = logging.getLogger(__name__)
API_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
REQUEST_TIMEOUT = (5, 15)
TARGET_PREFIX = int(os.getenv("TARGET_PREFIX", "24"))
MAX_SUBNETS_PER_PREFIX = int(os.getenv("MAX_SUBNETS_PER_PREFIX", "20000"))
ACCOUNT_NAME = os.getenv("ACCOUNT_NAME", "Unknown Account") 


def build_session() -> requests.Session:
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET",),
    )
    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def get_asn_prefixes(asn: str, session: requests.Session) -> list[str]:
    try:
        response = session.get(API_URL, params={"resource": asn}, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        payload = response.json()
        prefixes = payload.get("data", {}).get("prefixes", [])
        return [item["prefix"] for item in prefixes if "prefix" in item]
    except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
        LOGGER.warning("Failed to fetch prefixes for %s: %s", asn, exc)
        return []


def iter_target_subnets(prefix: str, target_prefix: int, max_subnets: int) -> Iterable[ipaddress._BaseNetwork]:
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        LOGGER.warning("Skipping invalid prefix: %s", prefix)
        return

    if net.version != 4:
        LOGGER.info("Skipping non-IPv4 prefix: %s", prefix)
        return

    if target_prefix < net.prefixlen:
        # Prefix is already narrower than target; use as-is.
        yield net
        return

    generated = 0
    for sub in net.subnets(new_prefix=target_prefix):
        yield sub
        generated += 1
        if generated >= max_subnets:
            LOGGER.warning("Reached max_subnets=%s for prefix=%s", max_subnets, prefix)
            return


def start_mass_hunt(asn_list: list[str]) -> None:
    if not asn_list:
        LOGGER.info("No ASNs provided")
        return

    dispatched = 0
    failed = 0
    with build_session() as session:
        for asn in asn_list:
            prefixes = get_asn_prefixes(asn, session)
            LOGGER.info("ASN %s: %d prefixes", asn, len(prefixes))
            for prefix in prefixes:
                for subnet in iter_target_subnets(prefix, TARGET_PREFIX, MAX_SUBNETS_PER_PREFIX):
                    try:
                        app.send_task("tasks.process_subnet", args=[str(subnet)])
                        dispatched += 1
                    except Exception as exc:  # celery/kombu/redis errors vary by environment
                        failed += 1
                        LOGGER.warning("Failed to dispatch task for subnet %s: %s", subnet, exc)

    LOGGER.info("Dispatch complete. Tasks sent: %d (failed: %d)", dispatched, failed)
    if telegram_is_enabled():
        asn_summary = ", ".join(asn_list)
        msg = (
            "Vulscanner v2 dispatch complete\n"
            f"ASNs: {asn_summary}\n"
            f"Tasks dispatched: {dispatched}\n"
            f"Tasks failed: {failed}\n"
            f"Account: {ACCOUNT_NAME}"
        )
        send_telegram_message_sync(msg)


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Example ASN
    start_mass_hunt(["AS14061"])
