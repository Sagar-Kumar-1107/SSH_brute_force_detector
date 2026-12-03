"""CLI pipeline connecting log collection, parsing, and brute-force detection."""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from python_engine.collector import LogFileCollector
from python_engine.database import DetectorDatabase
from python_engine.detector import Alert, RollingWindowDetector
from python_engine.parser import NormalizedEvent, parse_line


@dataclass
class PipelineConfig:
    """Resolved runtime configuration for the SSH detection pipeline."""

    log_path: str = "sample_logs/failed_password.log"
    max_failures: int = 5
    window_seconds: int = 60
    cooldown_seconds: int = 300
    allowlist: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    db_path: str = "data/detector.db"


def load_config(config_path: Optional[str | Path] = None) -> PipelineConfig:
    """Load pipeline configuration from TOML, falling back to defaults."""
    cfg = PipelineConfig()
    if config_path is None:
        return cfg

    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")

    with path.open("rb") as handle:
        raw: dict[str, Any] = tomllib.load(handle)

    source = raw.get("source", {})
    detector = raw.get("detector", {})
    database = raw.get("database", {})

    if "log_path" in source:
        cfg.log_path = str(source["log_path"])
    if "max_failures" in detector:
        cfg.max_failures = int(detector["max_failures"])
    if "window_seconds" in detector:
        cfg.window_seconds = int(detector["window_seconds"])
    if "cooldown_seconds" in detector:
        cfg.cooldown_seconds = int(detector["cooldown_seconds"])
    if "allowlist" in detector:
        cfg.allowlist = [str(ip) for ip in detector["allowlist"]]
    if "path" in database:
        cfg.db_path = str(database["path"])

    return cfg


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ssh-detector",
        description="SSH brute-force log collector, parser, and rolling-window detector.",
    )
    parser.add_argument("--config", help="Path to TOML configuration file.")
    parser.add_argument("--file", dest="log_file", help="Path to SSH log file to process.")
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Tail the log file continuously instead of exiting at EOF.",
    )
    parser.add_argument(
        "--db",
        dest="db_path",
        help="SQLite database path (default: data/detector.db or [database].path).",
    )
    parser.add_argument(
        "--state-file",
        help="Optional JSON file to persist file inode/offset across restarts.",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Default year for syslog timestamps lacking a year.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit triggered alerts as JSON lines.",
    )
    return parser


def run_pipeline(
    *,
    log_path: str | Path,
    db_path: Optional[str | Path] = "data/detector.db",
    follow: bool = False,
    state_path: Optional[str | Path] = None,
    config: Optional[PipelineConfig] = None,
    default_year: Optional[int] = None,
    json_output: bool = False,
) -> tuple[int, list[Alert]]:
    """Run collection -> parsing -> detection -> SQLite persistence."""
    cfg = config or PipelineConfig()
    collector = LogFileCollector(log_path, state_path=state_path)
    detector = RollingWindowDetector(
        max_failures=cfg.max_failures,
        window_seconds=cfg.window_seconds,
        cooldown_seconds=cfg.cooldown_seconds,
        allowlist=cfg.allowlist,
    )
    db = DetectorDatabase(db_path) if db_path is not None else None

    event_count = 0
    alerts: list[Alert] = []
    line_iter = collector.follow() if follow else collector.read_static()

    try:
        for line in line_iter:
            if not line.strip():
                continue
            event: NormalizedEvent = parse_line(line, default_year=default_year)
            event_count += 1
            if db is not None:
                db.insert_event(event, commit=follow)
            alert = detector.process_event(event)
            if alert is not None:
                alerts.append(alert)
                if db is not None:
                    db.insert_alert(alert, commit=follow)
                if json_output:
                    print(json.dumps(alert.to_dict()), flush=True)
                else:
                    print(
                        f"[ALERT] severity={alert.severity} ip={alert.source_ip} "
                        f"failures={alert.failure_count}/{alert.window_seconds}s "
                        f"first={alert.first_seen} last={alert.last_seen}",
                        flush=True,
                    )
    except KeyboardInterrupt:
        pass
    finally:
        if db is not None:
            db.commit()
            db.close()

    return event_count, alerts


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint."""
    arg_parser = build_parser()
    args = arg_parser.parse_args(argv)

    cfg = load_config(args.config)
    log_path = args.log_file or cfg.log_path
    db_path = args.db_path or cfg.db_path
    state_path = args.state_file
    if state_path is None and args.follow:
        state_path = f"{db_path}.state.json"

    event_count, alerts = run_pipeline(
        log_path=log_path,
        db_path=db_path,
        follow=args.follow,
        state_path=state_path,
        config=cfg,
        default_year=args.year,
        json_output=args.json_output,
    )
    if not args.json_output:
        print(f"Processed {event_count} events; triggered {len(alerts)} alert(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
