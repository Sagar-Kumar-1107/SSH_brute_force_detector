"""Rolling-window SSH brute-force detection engine."""

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import ipaddress
from typing import Iterable, Optional

from python_engine.parser import NormalizedEvent

QUALIFYING_FAILURE_TYPES = frozenset({"failed_password", "invalid_user"})


@dataclass(frozen=True)
class Alert:
    """Detection alert raised when an IP crosses the failure threshold."""

    source_ip: str
    first_seen: str
    last_seen: str
    failure_count: int
    window_seconds: int
    severity: str
    status: str = "open"

    def to_dict(self) -> dict[str, str | int]:
        """Return the alert as a JSON-serializable dictionary."""
        return asdict(self)


def _normalize_allowlist(allowlist: Optional[Iterable[str]]) -> frozenset[str]:
    """Normalize valid IP strings in an allow-list for canonical matching."""
    normalized: set[str] = set()
    if not allowlist:
        return frozenset()
    for entry in allowlist:
        try:
            normalized.add(str(ipaddress.ip_address(entry.strip())))
        except ValueError:
            continue
    return frozenset(normalized)


def _parse_event_time(ts_str: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into an aware datetime."""
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(ts_str)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


class RollingWindowDetector:
    """Detects repeated SSH authentication failures per IP in a rolling window."""

    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_seconds: int = 60,
        cooldown_seconds: int = 300,
        allowlist: Optional[Iterable[str]] = None,
    ) -> None:
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        if window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be >= 0")

        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self.allowlist = _normalize_allowlist(allowlist)

        self._failures: dict[str, deque[datetime]] = defaultdict(deque)
        self._last_alerted: dict[str, datetime] = {}

    def _insert_sorted(self, dq: deque[datetime], ts: datetime) -> None:
        """Insert timestamp into deque maintaining chronological order."""
        if not dq or ts >= dq[-1]:
            dq.append(ts)
            return
        # Handle out-of-order events without breaking O(1) fast path.
        tail: list[datetime] = []
        while dq and dq[-1] > ts:
            tail.append(dq.pop())
        dq.append(ts)
        while tail:
            dq.append(tail.pop())

    def _determine_severity(self, failure_count: int) -> str:
        """Compute alert severity relative to configured threshold."""
        if failure_count >= self.max_failures * 2:
            return "high"
        return "medium"

    def process_event(self, event: NormalizedEvent) -> Optional[Alert]:
        """Process a single normalized event and return an Alert if triggered."""
        if event.event_type not in QUALIFYING_FAILURE_TYPES:
            return None
        if not event.source_ip or event.source_ip in self.allowlist:
            return None

        ts = _parse_event_time(event.timestamp)
        if ts is None:
            return None

        dq = self._failures[event.source_ip]
        self._insert_sorted(dq, ts)

        window_end = dq[-1]
        while dq and (window_end - dq[0]).total_seconds() > self.window_seconds:
            dq.popleft()

        count = len(dq)
        if count < self.max_failures:
            return None

        last_alert = self._last_alerted.get(event.source_ip)
        if (
            last_alert is not None
            and (window_end - last_alert).total_seconds() < self.cooldown_seconds
        ):
            return None

        self._last_alerted[event.source_ip] = window_end
        return Alert(
            source_ip=event.source_ip,
            first_seen=dq[0].isoformat(),
            last_seen=window_end.isoformat(),
            failure_count=count,
            window_seconds=self.window_seconds,
            severity=self._determine_severity(count),
            status="open",
        )

    def process_events(self, events: Iterable[NormalizedEvent]) -> list[Alert]:
        """Process a sequence of normalized events and return all raised alerts."""
        alerts: list[Alert] = []
        for event in events:
            alert = self.process_event(event)
            if alert is not None:
                alerts.append(alert)
        return alerts
