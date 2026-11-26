"""Run the UI and API together. No Node.js or model training is needed."""
from __future__ import annotations

import argparse
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="Start Diraei locally (UI + API).")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    os.chdir(ROOT)
    try:
        import uvicorn
        from app.main import app, pipeline
    except ImportError as exc:
        raise SystemExit(
            "Missing dependency. Run: python -m pip install -r requirements.txt\n"
            "On Windows, use run_windows.bat instead."
        ) from exc
    if not pipeline.ml_classifier.is_loaded:
        raise SystemExit(
            "Model missing. Extract the complete ZIP, including app/models/, then retry."
        )
    print(f"\nDiraei: http://127.0.0.1:{args.port}", flush=True)
    print(f"Model loaded: {pipeline.ml_classifier.version}", flush=True)
    print("Keep this window open. Press Ctrl+C to stop.\n", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
