"""ThreatLens — In-memory scan history ring buffer."""

from __future__ import annotations

from collections import deque
from threading import Lock
from typing import List

from backend.config import HISTORY_MAXLEN
from backend.schemas import AnalysisResult

_lock = Lock()
_history: deque[AnalysisResult] = deque(maxlen=HISTORY_MAXLEN)


def add_result(result: AnalysisResult) -> None:
    with _lock:
        _history.appendleft(result)


def list_results() -> List[AnalysisResult]:
    with _lock:
        return list(_history)
