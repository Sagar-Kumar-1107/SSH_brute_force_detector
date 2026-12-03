"""SSH authentication log parser and event normalizer."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone, tzinfo
import ipaddress
import re
from typing import Optional

VALID_EVENT_TYPES = frozenset(
    {
        "failed_password",
        "invalid_user",
        "accepted_password",
        "accepted_publickey",
        "other",
        "parse_error",
    }
)

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\[:\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# Ordered from most specific authentication events to general sshd notices.
_SSHD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "failed_password",
        re.compile(
            r"^Failed password for (?:invalid user )?(?P<username>\S+) "
            r"from (?P<ip>\S+) port \d+(?:\s|$)"
        ),
    ),
    (
        "invalid_user",
        re.compile(
            r"^(?:Invalid user|Connection closed by invalid user|"
            r"Disconnected from invalid user) (?P<username>\S+) "
            r"(?:from )?(?P<ip>\S+) port \d+(?:\s|$)"
        ),
    ),
    (
        "accepted_password",
        re.compile(
            r"^Accepted password for (?P<username>\S+) "
            r"from (?P<ip>\S+) port \d+(?:\s|$)"
        ),
    ),
    (
        "accepted_publickey",
        re.compile(
            r"^Accepted publickey for (?P<username>\S+) "
            r"from (?P<ip>\S+) port \d+(?:\s|$)"
        ),
    ),
)

_TRUNCATED_AUTH_PREFIXES = (
    "Failed password ",
    "Invalid user ",
    "Accepted password ",
    "Accepted publickey ",
)

_OTHER_SSHD_PREFIXES = (
    "Server listening on ",
    "Received disconnect from ",
    "Disconnected from ",
    "Connection closed by ",
    "pam_unix(",
)


@dataclass(frozen=True)
class NormalizedEvent:
    """Normalized representation of a single log line."""

    timestamp: Optional[str]
    source_ip: Optional[str]
    username: Optional[str]
    event_type: str
    raw_message: str

    def to_dict(self) -> dict[str, Optional[str]]:
        """Return the event as a JSON-serializable dictionary."""
        return asdict(self)


def _parse_timestamp(
    ts_str: str,
    default_year: int,
    default_tz: tzinfo,
) -> Optional[str]:
    """Parse BSD syslog or ISO-8601 timestamp into an ISO-8601 string."""
    if ts_str[0].isdigit():
        normalized = ts_str.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=default_tz)
        return dt.isoformat()

    # BSD syslog format lacks year and timezone (e.g. "Dec  3 10:15:01").
    collapsed = " ".join(ts_str.split())
    try:
        dt = datetime.strptime(f"{default_year} {collapsed}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    return dt.replace(tzinfo=default_tz).isoformat()


def _validate_ip(raw_ip: str) -> Optional[str]:
    """Validate and normalize an IPv4 or IPv6 address, returning None if invalid."""
    try:
        return str(ipaddress.ip_address(raw_ip))
    except ValueError:
        return None


def parse_line(
    line: str,
    *,
    default_year: Optional[int] = None,
    default_tz: tzinfo = timezone.utc,
) -> NormalizedEvent:
    """Parse a single SSH log line into a NormalizedEvent.

    Unrecognized or malformed lines never raise exceptions and never fabricate
    IP addresses; they return event_type 'other' or 'parse_error' with the
    original raw_message preserved.
    """
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return NormalizedEvent(
            timestamp=None,
            source_ip=None,
            username=None,
            event_type="parse_error",
            raw_message=raw,
        )

    prefix_match = _SYSLOG_PREFIX_RE.match(raw)
    if not prefix_match:
        return NormalizedEvent(
            timestamp=None,
            source_ip=None,
            username=None,
            event_type="parse_error",
            raw_message=raw,
        )

    year = default_year if default_year is not None else datetime.now(default_tz).year
    timestamp = _parse_timestamp(prefix_match.group("ts"), year, default_tz)
    if timestamp is None:
        return NormalizedEvent(
            timestamp=None,
            source_ip=None,
            username=None,
            event_type="parse_error",
            raw_message=raw,
        )

    proc = prefix_match.group("proc")
    msg = prefix_match.group("msg")

    if proc != "sshd":
        return NormalizedEvent(
            timestamp=timestamp,
            source_ip=None,
            username=None,
            event_type="other",
            raw_message=raw,
        )

    for event_type, pattern in _SSHD_PATTERNS:
        match = pattern.match(msg)
        if match:
            ip = _validate_ip(match.group("ip"))
            if ip is None:
                return NormalizedEvent(
                    timestamp=timestamp,
                    source_ip=None,
                    username=None,
                    event_type="parse_error",
                    raw_message=raw,
                )
            return NormalizedEvent(
                timestamp=timestamp,
                source_ip=ip,
                username=match.group("username"),
                event_type=event_type,
                raw_message=raw,
            )

    if msg.startswith(_TRUNCATED_AUTH_PREFIXES):
        return NormalizedEvent(
            timestamp=timestamp,
            source_ip=None,
            username=None,
            event_type="parse_error",
            raw_message=raw,
        )

    if msg.startswith(_OTHER_SSHD_PREFIXES):
        return NormalizedEvent(
            timestamp=timestamp,
            source_ip=None,
            username=None,
            event_type="other",
            raw_message=raw,
        )

    return NormalizedEvent(
        timestamp=timestamp,
        source_ip=None,
        username=None,
        event_type="parse_error",
        raw_message=raw,
    )
