"""Cross-platform launcher for Suspicious (Windows, macOS, Linux).

Runs:
  1. python seed.py (if suspicious.db does not exist yet or --reseed is passed)
  2. uvicorn app.main:app --reload --port 8000
  3. npm run dev (in frontend/)
"""
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND_DIR = ROOT / "backend"
FRONTEND_DIR = ROOT / "frontend"
DB_FILE = BACKEND_DIR / "suspicious.db"


def main():
    reseed = "--reseed" in sys.argv
    if reseed or not DB_FILE.exists():
        print("[run.py] Seeding SQLite database...")
        subprocess.run([sys.executable, "seed.py"], cwd=str(BACKEND_DIR), check=True)

    npm_cmd = "npm.cmd" if platform.system() == "Windows" else "npm"

    print("[run.py] Starting FastAPI backend on http://localhost:8000 ...")
    backend_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--reload", "--port", "8000"],
        cwd=str(BACKEND_DIR),
    )

    print("[run.py] Starting Vite frontend on http://localhost:3000 ...")
    frontend_proc = subprocess.Popen(
        [npm_cmd, "run", "dev"],
        cwd=str(FRONTEND_DIR),
    )

    print("\nSuspicious is starting:")
    print("  Frontend: http://localhost:3000")
    print("  Backend : http://localhost:8000/api/docs")
    print("  Press Ctrl+C to stop both servers.\n")

    try:
        while True:
            if backend_proc.poll() is not None:
                print("[run.py] Backend exited.")
                break
            if frontend_proc.poll() is not None:
                print("[run.py] Frontend exited.")
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\n[run.py] Stopping servers...")
    finally:
        for proc in (frontend_proc, backend_proc):
            if proc.poll() is None:
                proc.terminate()
        for proc in (frontend_proc, backend_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
