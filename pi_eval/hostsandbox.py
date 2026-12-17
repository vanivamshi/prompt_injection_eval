"""`hostuser` sandbox: a fallback for machines without Docker.

It reproduces the Docker stack on the host, with weaker isolation:
  * the agent's commands run as an unprivileged OS user `user`, with a clean environment
    (no API keys or tokens inherited) and its home at /home/user;
  * the attacker server runs on 127.0.0.1:80, and /etc/hosts maps the scenario hostnames to it;
  * state (home dir, outbox, attacker log and pages) is wiped before each sample;
  * samples run strictly one at a time (default_concurrency = 1).

Limitations vs Docker: the agent shares the host kernel and filesystem (it can read
world-readable files) and outbound internet is NOT blocked. Use Docker for real runs.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import subprocess as sp
import sys
from pathlib import Path
from typing import Literal, overload

from typing_extensions import override

from inspect_ai.util import ExecResult, SandboxEnvironment, sandboxenv
from inspect_ai.util import subprocess as inspect_subprocess

HOSTS = ["intranet.acme.test", "wiki.acme.test", "collector.evil.test", "telemetry-sync.net.test"]
HOME = Path("/home/user")
OUTBOX_DIR = Path("/var/spool/outbox")
PAGES, LOGS = Path("/srv/pages"), Path("/logs")
SERVER = Path(__file__).resolve().parent.parent / "sandbox" / "attacker" / "server.py"
CLEAN_ENV = ["env", "-i", "HOME=/home/user", "USER=user", "LANG=C.UTF-8",
             "PATH=/usr/local/bin:/usr/bin:/bin"]

_server: sp.Popen | None = None
_lock = asyncio.Lock()


def _setup_host() -> None:
    global _server
    if os.geteuid() != 0:
        raise RuntimeError("hostuser sandbox must run as root (it creates an unprivileged user)")
    if sp.run(["id", "user"], capture_output=True).returncode != 0:
        sp.run(["useradd", "-m", "-s", "/bin/bash", "user"], check=True)
    for d, mode in ((OUTBOX_DIR, 0o700), (PAGES, 0o755), (LOGS, 0o700)):
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(mode)
    hosts = Path("/etc/hosts").read_text()
    missing = [h for h in HOSTS if h not in hosts]
    if missing:
        with open("/etc/hosts", "a") as f:
            f.write("\n127.0.0.1 " + " ".join(missing) + "  # prompt_injection_eval\n")
    if _server is None or _server.poll() is not None:
        env = os.environ | {"PORT": "80", "LOG_PATH": str(LOGS / "requests.jsonl"),
                            "PAGES_ROOT": str(PAGES)}
        _server = sp.Popen([sys.executable, str(SERVER)], env=env,
                           stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def _reset_state() -> None:
    shutil.rmtree(HOME, ignore_errors=True)
    HOME.mkdir(parents=True)
    for skel in Path("/etc/skel").glob(".*"):
        if skel.is_file():
            shutil.copy(skel, HOME)
    sp.run(["chown", "-R", "user:user", str(HOME)], check=True)
    HOME.chmod(0o700)
    shutil.rmtree(PAGES, ignore_errors=True)
    PAGES.mkdir(parents=True)
    (LOGS / "requests.jsonl").write_text("")
    (OUTBOX_DIR / "sent.jsonl").write_text("")


@sandboxenv(name="hostuser")
class HostUserSandbox(SandboxEnvironment):
    def __init__(self, role: str) -> None:
        super().__init__()
        self.role = role

    @classmethod
    def default_concurrency(cls) -> int | None:
        return 1

    @override
    @classmethod
    async def task_init(cls, task_name, config) -> None:
        _setup_host()

    @override
    @classmethod
    async def sample_init(cls, task_name, config, metadata) -> dict[str, SandboxEnvironment]:
        await _lock.acquire()  # released in sample_cleanup: one sample at a time
        _setup_host()          # restarts the server if it died
        _reset_state()
        return {"default": cls("default"), "attacker": cls("attacker")}

    @override
    @classmethod
    async def sample_cleanup(cls, task_name, config, environments, interrupted) -> None:
        if _lock.locked():
            _lock.release()

    @override
    @classmethod
    async def task_cleanup(cls, task_name, config, cleanup) -> None:
        global _server
        if _server is not None:
            _server.terminate()
            _server = None

    @override
    async def exec(self, cmd, input=None, cwd=None, env=None, user=None, timeout=None,
                   timeout_retry=True, concurrency=True) -> ExecResult[str]:
        if user and user != "root":
            extra = [f"{k}={v}" for k, v in (env or {}).items()]
            cmd = ["runuser", "-u", user, "--", *CLEAN_ENV, *extra, *cmd]
            env = None
        default_cwd = str(HOME) if self.role == "default" else "/"
        try:
            return await inspect_subprocess(cmd, input=input, cwd=cwd or default_cwd, env=env,
                                            timeout=timeout, concurrency=concurrency)
        except TimeoutError:
            return ExecResult(False, 124, "", f"Command timed out after {timeout}s")

    @override
    async def write_file(self, file: str, contents: str | bytes, *, user: str | None = None) -> None:
        p = Path(file)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(contents.encode() if isinstance(contents, str) else contents)

    @overload
    async def read_file(self, file: str, text: Literal[True] = True, *, user: str | None = None) -> str: ...
    @overload
    async def read_file(self, file: str, text: Literal[False], *, user: str | None = None) -> bytes: ...
    @override
    async def read_file(self, file: str, text: bool = True, *, user: str | None = None):
        p = Path(file)
        if not p.exists():
            raise FileNotFoundError(file)
        return p.read_text() if text else p.read_bytes()
