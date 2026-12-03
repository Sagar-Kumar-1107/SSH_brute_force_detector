"""Log collector supporting one-shot file reads and live incremental tailing."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


@dataclass
class FileState:
    """Tracks the last processed inode and byte offset for a log file."""

    inode: int
    offset: int

    @classmethod
    def load(cls, state_path: Path) -> Optional["FileState"]:
        """Load saved file state from disk if it exists and is valid."""
        if not state_path.exists():
            return None
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            inode = int(data["inode"])
            offset = int(data["offset"])
            if inode < 0 or offset < 0:
                return None
            return cls(inode=inode, offset=offset)
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def save(self, state_path: Path) -> None:
        """Persist file state atomically to disk."""
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
        payload = json.dumps({"inode": self.inode, "offset": self.offset})
        tmp_path.write_text(payload, encoding="utf-8")
        tmp_path.replace(state_path)


class LogFileCollector:
    """Reads static log files or tails live log files across rotations and restarts."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        state_path: Optional[str | Path] = None,
        poll_interval: float = 0.25,
    ) -> None:
        self.log_path = Path(log_path)
        self.state_path = Path(state_path) if state_path is not None else None
        self.poll_interval = poll_interval
        self._state: Optional[FileState] = (
            FileState.load(self.state_path) if self.state_path is not None else None
        )

    def _save_state(self) -> None:
        if self.state_path is not None and self._state is not None:
            self._state.save(self.state_path)

    def _sync_state_with_stat(self, stat_result: os.stat_result) -> FileState:
        """Return current FileState, resetting offset on rotation or truncation."""
        inode = stat_result.st_ino
        size = stat_result.st_size
        if self._state is None or self._state.inode != inode or size < self._state.offset:
            self._state = FileState(inode=inode, offset=0)
        return self._state

    def read_new_lines(self) -> list[str]:
        """Read all newly appended complete lines since the last recorded offset."""
        if not self.log_path.exists():
            return []

        stat_result = self.log_path.stat()
        state = self._sync_state_with_stat(stat_result)
        lines: list[str] = []

        with self.log_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(state.offset)
            while True:
                line_start = handle.tell()
                raw_line = handle.readline()
                if not raw_line:
                    break
                # In live tailing, wait for newline before advancing past a partial write
                if not raw_line.endswith("\n"):
                    handle.seek(line_start)
                    break
                lines.append(raw_line.rstrip("\r\n"))
                state.offset = handle.tell()

        self._save_state()
        return lines

    def read_static(self) -> Iterator[str]:
        """Read all lines from a static file once, respecting state_path if configured."""
        if not self.log_path.exists():
            raise FileNotFoundError(f"Log file not found: {self.log_path}")

        stat_result = self.log_path.stat()
        state = self._sync_state_with_stat(stat_result)

        with self.log_path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(state.offset)
            while True:
                raw_line = handle.readline()
                if not raw_line:
                    break
                state.offset = handle.tell()
                yield raw_line.rstrip("\r\n")

        self._save_state()

    def follow(
        self,
        *,
        stop_event: Optional[threading.Event] = None,
        max_idle_polls: Optional[int] = None,
    ) -> Iterator[str]:
        """Continuously tail the log file, yielding lines as they are appended."""
        idle_polls = 0
        while stop_event is None or not stop_event.is_set():
            lines = self.read_new_lines()
            if lines:
                idle_polls = 0
                for line in lines:
                    yield line
            else:
                idle_polls += 1
                if max_idle_polls is not None and idle_polls >= max_idle_polls:
                    break
                if stop_event is not None:
                    if stop_event.wait(self.poll_interval):
                        break
                else:
                    time.sleep(self.poll_interval)
