"""Read-only local Flask dashboard for visualizing SSH events and alerts."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Optional

from flask import Flask, jsonify, render_template, request

from python_engine.database import DetectorDatabase
from python_engine.parser import VALID_EVENT_TYPES


def create_app(db_path: str | Path = "data/detector.db") -> Flask:
    """Create and configure the read-only Flask dashboard application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    resolved_db = Path(db_path)
    app.config["DB_PATH"] = str(resolved_db)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"}), 200

    @app.get("/api/summary")
    def api_summary():
        with DetectorDatabase(app.config["DB_PATH"]) as db:
            return jsonify(
                {
                    "summary": db.get_summary(),
                    "alerts": db.get_recent_alerts(limit=25),
                    "top_ips": db.get_top_offending_ips(limit=10),
                }
            )

    @app.get("/")
    def index():
        event_type = request.args.get("event_type", "").strip() or None
        source_ip = request.args.get("source_ip", "").strip() or None

        with DetectorDatabase(app.config["DB_PATH"]) as db:
            summary = db.get_summary()
            alerts = db.get_recent_alerts(limit=25)
            top_ips = db.get_top_offending_ips(limit=10)
            events = db.get_recent_events(
                limit=100,
                event_type=event_type,
                source_ip=source_ip,
            )

        return render_template(
            "index.html",
            summary=summary,
            alerts=alerts,
            top_ips=top_ips,
            events=events,
            event_types=sorted(VALID_EVENT_TYPES),
            selected_event_type=event_type or "",
            selected_source_ip=source_ip or "",
            db_path=app.config["DB_PATH"],
        )

    return app


def main(argv: Optional[list[str]] = None) -> None:
    """Run the local Flask development server bound to 127.0.0.1 by default."""
    parser = argparse.ArgumentParser(description="SSH Brute-Force Detector Dashboard")
    parser.add_argument("--db", default="data/detector.db", help="Path to SQLite database.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000).")
    args = parser.parse_args(argv)

    app = create_app(db_path=args.db)
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
