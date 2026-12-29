"""One-command cross-platform launcher for AIRA V2 (Windows & Linux/macOS).

Starts:
  1. Live FastAPI Telemetry Server on http://127.0.0.1:8001 (9 injectable scenarios)
  2. Editorial Streamlit Dashboard on http://127.0.0.1:8501 (Level 1 + Level 2 Approval Gate)
"""

from __future__ import annotations

import subprocess
import sys
import time


def main() -> None:
    print("[AIRA V2] Starting Live Read-Only Telemetry Server on http://127.0.0.1:8001 ...")
    api_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "sim.live_platform:app", "--host", "127.0.0.1", "--port", "8001"],
    )
    time.sleep(2.0)
    print("[AIRA V2] Starting Editorial Dashboard on http://127.0.0.1:8501 ...")
    try:
        subprocess.run(
            [sys.executable, "-m", "streamlit", "run", "app.py", "--server.port", "8501"],
            check=False,
        )
    except KeyboardInterrupt:
        print("\n[AIRA V2] Shutting down cleanly...")
    finally:
        api_proc.terminate()
        try:
            api_proc.wait(timeout=5)
        except Exception:
            api_proc.kill()


if __name__ == "__main__":
    main()
