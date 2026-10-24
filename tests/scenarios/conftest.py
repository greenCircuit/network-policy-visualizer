"""Fixtures for declarative scenarios: binary path + per-scenario server.

ALATYR_BINARY set → use that prebuilt binary (CI artifact from build-binary).
Unset → `go build` once per session for local runs.
"""

from __future__ import annotations

import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterator

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_READY_TIMEOUT = 30.0
SERVER_READY_POLL = 0.1


@pytest.fixture(scope="session")
def alatyr_binary(tmp_path_factory) -> str:
    prebuilt = os.environ.get("ALATYR_BINARY")
    if prebuilt:
        return prebuilt
    binary = tmp_path_factory.mktemp("bin") / "alatyr"
    subprocess.run(["go", "build", "-o", str(binary), "."], cwd=REPO_ROOT, check=True)
    return str(binary)


@pytest.fixture
def start_server(alatyr_binary, tmp_path) -> Iterator[Callable[[Path], str]]:
    """Factory: boot binary with `-f <scenario dir>`, return base URL.
    config.yaml in the dir → passed as CONFIG_PATH. Killed on teardown."""
    processes: list[subprocess.Popen] = []

    def start(scenario_dir: Path) -> str:
        environment = os.environ.copy()
        environment["BACKEND_PORT"] = str(_free_port())
        environment["METRICS_PORT"] = str(_free_port())
        config_path = scenario_dir / "config.yaml"
        if config_path.exists():
            environment["CONFIG_PATH"] = str(config_path)
        # log to file, not PIPE — unread pipe fills and blocks the server
        log_path = tmp_path / f"{scenario_dir.name}.log"
        with log_path.open("wb") as log_file:
            process = subprocess.Popen(
                [alatyr_binary, "-f", str(scenario_dir)],
                env=environment,
                stdout=log_file,
                stderr=subprocess.STDOUT,
            )
        processes.append(process)
        base_url = f"http://127.0.0.1:{environment['BACKEND_PORT']}"
        _wait_until_ready(process, base_url, log_path)
        return base_url

    yield start
    for process in processes:
        process.kill()
        process.wait()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_until_ready(process: subprocess.Popen, base_url: str, log_path: Path) -> None:
    deadline = time.monotonic() + SERVER_READY_TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail(f"server exited early:\n{log_path.read_text()}")
        try:
            if requests.get(f"{base_url}/api/cluster-state", timeout=1).ok:
                return
        except requests.ConnectionError:
            pass
        time.sleep(SERVER_READY_POLL)
    pytest.fail(f"server never became ready on {base_url}:\n{log_path.read_text()}")
