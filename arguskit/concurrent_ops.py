"""Thread-pool concurrency helper for batch OSINT and recon tasks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, TypeVar

from . import config

T = TypeVar("T")
R = TypeVar("R")


def run_parallel(
    fn: Callable[[T], R],
    items: Iterable[T],
    max_workers: int | None = None,
) -> list[tuple[T, R | None, Exception | None]]:
    """Run ``fn`` over ``items`` concurrently, returning ``(item, result, error)``."""
    item_list = list(items)
    if not item_list:
        return []
    workers = max_workers or int(config.load_config().get("threads", 16))
    workers = max(1, min(workers, len(item_list), 64))
    results: list[tuple[T, R | None, Exception | None]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(fn, item): item for item in item_list}
        for fut in as_completed(future_map):
            item = future_map[fut]
            try:
                results.append((item, fut.result(), None))
            except Exception as exc:
                results.append((item, None, exc))
    return results
