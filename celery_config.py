from __future__ import annotations

import os
from celery import Celery


def _get_int_env(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


BROKER_URL = os.getenv("BROKER_URL", "redis://localhost:6379/0")
RESULT_BACKEND = os.getenv("RESULT_BACKEND", BROKER_URL)
WORKER_CONCURRENCY = _get_int_env("WORKER_CONCURRENCY", 10)

app = Celery("hunting_cluster_v2", broker=BROKER_URL, backend=RESULT_BACKEND)

app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    worker_concurrency=WORKER_CONCURRENCY,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=_get_int_env("TASK_TIME_LIMIT", 600),
)
