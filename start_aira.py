"""One-command cross-platform launcher for AIRA (Windows & Linux/macOS).

Starts:
  1. Live FastAPI Telemetry Server on http://127.0.0.1:8001
  2. Humanized Streamlit Dashboard on http://127.0.0.1:8501
"""

from __future__ import annotations

import subprocess
import sys
import time


def main() -> None:
    print("[AIRA] Starting Live Read-Only Telemetry Server on http://127.0.0.1:8001 ...")
    api_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "sim.live_platform:app", "--host", "127.0.0.1", "--port", "8001"],
    )
    time.sleep(2.0)
    print("[AIRA] Starting Humanized Streamlit Dashboard on http://127.0.0.1:8501 ...")
    try:
        subprocess.run(
            [sys.executable, "-m", "streamlit", "run", "app.py", "--server.port", "8501"],
            check=False,
        )
    except KeyboardInterrupt:
        print("\n[AIRA] Shutting down cleanly...")
    finally:
        api_proc.terminate()
        api_proc.wait(timeout=5)


if __name__ == "__main__":
    main()
