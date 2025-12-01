# scanners/ui_helpers.py
"""
UI helper functions used by Streamlit app.

Functions:
- run_command_live(cmd, cwd=None): generator yielding (stdout_line, returncode_when_done)
- safe_load_json(path): load JSON or return None
- latest_file_in_dir(dirpath, pattern=None): helpful for picking latest output
"""

import subprocess
import shlex
import json
import os
from typing import Generator, Tuple, Optional, List

def run_command_live(cmd: List[str], cwd: Optional[str] = None) -> Generator[Tuple[str, Optional[int]], None, None]:
    """
    Run command as subprocess and yield stdout lines as they appear.
    Each yield is (line, None). After process ends, yield ("__RETURN_CODE__:<code>", code).
    cmd should be a list of args (safe) not a single shell string.
    """
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            yield (line.rstrip("\n"), None)
        ret = proc.wait()
        yield (f"__RETURN_CODE__:{ret}", ret)
    finally:
        if proc.poll() is None:
            proc.kill()

def safe_load_json(path: str):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None

def latest_file_in_dir(dirpath: str, ext: str = ".json"):
    if not os.path.isdir(dirpath):
        return None
    files = [os.path.join(dirpath, f) for f in os.listdir(dirpath) if f.lower().endswith(ext.lower())]
    if not files:
        return None
    files.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    return files[0]
