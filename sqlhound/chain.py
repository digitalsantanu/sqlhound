"""Optional bridge to sqlmap / ghauri for exploitation after detection."""
from __future__ import annotations

import shutil
import subprocess
from typing import Dict, List, Optional

from .detect.models import Finding

TOOLS = ("sqlmap", "ghauri")


def available() -> Dict[str, Optional[str]]:
    return {name: shutil.which(name) for name in TOOLS}


def build_command(tool: str, finding: Finding, extra: Optional[List[str]] = None) -> Optional[List[str]]:
    binary = shutil.which(tool)
    if not binary:
        return None
    if finding.point_kind == "query":
        command = [binary, "-u", finding.url, "-p", finding.point_name, "--batch"]
    elif finding.point_kind == "form":
        command = [binary, "-u", finding.url, "--data", "x=1", "-p", finding.point_name, "--batch"]
    else:
        return None
    if tool == "ghauri":
        # ghauri has no --risk and supports B/E/U/S/T (no stacked-query Q)
        command += ["--level", "3", "--technique", "BEST"]
    else:
        command += ["--level", "3", "--risk", "2", "--technique", "BEUSTQ"]
    if extra:
        command += extra
    return command


def run(command: List[str], timeout: int = 300) -> int:
    try:
        return subprocess.call(command, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return 1
