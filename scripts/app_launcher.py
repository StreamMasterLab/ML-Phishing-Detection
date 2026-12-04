"""Local single-process backend launcher. No remote shutdown endpoint."""
import argparse
import errno
import json
import os
import re
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "data" / "external" / "runtime"
MODEL = ROOT / "models" / "v2_1"
TOKEN_PATTERN = re.compile(r"[0-9a-f]{32}")


class AlreadyRunning(RuntimeError):
    pass


@contextmanager
def instance_lock(runtime):
    """OS-owned lock releases even when the launcher process exits unexpectedly."""
    runtime.mkdir(parents=True, exist_ok=True)
    with (runtime / "backend.lock").open("a+b") as handle:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK) or getattr(exc, "winerror", None) in (32, 33):
                raise AlreadyRunning("A managed backend is already starting or running.") from exc
            raise
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def is_running(runtime):
    try:
        with instance_lock(runtime):
            return False
    except AlreadyRunning:
        return True


def read_state(runtime):
    try:
        state = json.loads((runtime / "backend.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, UnicodeError):
        return None
    if not isinstance(state, dict):
        return None
    token = state.get("token")
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        return None
    return state


def stop_path(runtime, token):
    if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
        raise ValueError("Invalid launcher token")
    return runtime / ("stop-" + token)


def verify_artifacts(model):
    for name in ("best_model.joblib", "model_metadata.json"):
        if not (model / name).is_file():
            raise RuntimeError(f"Missing trusted V2.1 artifact: {model / name}")
    metadata = json.loads((model / "model_metadata.json").read_text(encoding="utf-8-sig"))
    if str(metadata.get("model_version")) != "2.1":
        raise RuntimeError("Expected model version 2.1")
    if str(metadata.get("feature_version")) != "2.0" or metadata.get("feature_count") != 37:
        raise RuntimeError("Expected feature version 2.0 with 37 features")


def serve(runtime=RUNTIME, model=MODEL, app="backend.main:app", port=8000):
    import uvicorn
    verify_artifacts(model)
    os.environ["MODEL_VERSION"] = "2.1"
    with instance_lock(runtime):
        # Only the current lock holder can publish its session.
        token = uuid.uuid4().hex
        signal = stop_path(runtime, token)
        state_file = runtime / "backend.json"
        temporary = runtime / ("state-" + token + ".tmp")
        state = {"token": token, "pid": os.getpid()}
        done = threading.Event()
        watcher = None
        try:
            temporary.write_text(json.dumps(state), encoding="utf-8")
            os.replace(temporary, state_file)
            server = uvicorn.Server(uvicorn.Config(
                app, host="127.0.0.1", port=port,
                reload=False, workers=1, timeout_graceful_shutdown=30,
            ))

            def watch_stop():
                while not done.wait(0.25):
                    if signal.exists():
                        server.should_exit = True
                        return

            watcher = threading.Thread(target=watch_stop, daemon=True)
            watcher.start()
            print(f"Starting local backend on http://127.0.0.1:{port}", flush=True)
            print("Keep this window open. Use stop_app.bat or Ctrl+C to stop.", flush=True)
            server.run()
            if not server.started and not signal.exists():
                return 1
            return 0
        finally:
            done.set()
            if watcher is not None:
                watcher.join(timeout=2)
            temporary.unlink(missing_ok=True)
            state_file.unlink(missing_ok=True)
            signal.unlink(missing_ok=True)


def request_stop(runtime=RUNTIME, timeout=45):
    if not is_running(runtime):
        print("No managed backend is running. Other processes were not stopped.")
        return 0
    state = read_state(runtime)
    if state is None:
        print("Launcher is starting or its state is unavailable. Retry shortly.", file=sys.stderr)
        return 1
    token = state["token"]
    signal = stop_path(runtime, token)
    signal.touch(exist_ok=True)
    print("Graceful shutdown requested.", flush=True)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = read_state(runtime)
        if current is None or current["token"] != token or not is_running(runtime):
            signal.unlink(missing_ok=True)
            print("Managed backend stopped.")
            return 0
        time.sleep(0.25)
    print("Shutdown not confirmed. Check the launcher window; no process was force-killed.", file=sys.stderr)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start", "stop"))
    args = parser.parse_args()
    os.chdir(ROOT)
    try:
        return serve() if args.command == "start" else request_stop()
    except (AlreadyRunning, OSError, ValueError, RuntimeError) as exc:
        print(f"Launcher error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
