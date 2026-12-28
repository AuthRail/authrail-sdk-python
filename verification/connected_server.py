"""Run the installed candidate with real server services in disposable PostgreSQL.

Requires sibling server source/dependencies, Docker and an already verified
native sidecar candidate. Existing services, environment files and data are not used.
"""

import argparse
import json
import os
import pathlib
import secrets
import signal
import subprocess
import tempfile
import time
import uuid
import venv

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--wheel", type=pathlib.Path, required=True)
parser.add_argument("--sidecar", type=pathlib.Path, required=True)
options = parser.parse_args()
wheel = options.wheel.resolve(strict=True)
sidecar_binary = options.sidecar.resolve(strict=True)
root = pathlib.Path(__file__).resolve().parents[2]
server = root / "authrail-server"
if os.name != "posix":
    raise SystemExit("Run this maintainer verification on macOS or Linux.")
if not (server / "node_modules/.bin/jest").is_file():
    raise SystemExit("Install the sibling authrail-server dependencies before verification.")
name = "authrail-python-connected-" + uuid.uuid4().hex[:10]


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


env = dict(
    os.environ,
    DOTENV_CONFIG_PATH="/dev/null",
    DOTENV_CONFIG_QUIET="true",
    OTEL_SDK_ENABLED="false",
    NODE_OPTIONS="--experimental-vm-modules",
    NODE_ENV="test",
    BETTER_AUTH_URL="http://127.0.0.1:3086",
    BETTER_AUTH_SECRET=secrets.token_hex(32),
    RESEND_API_KEY="re_isolated_fixture_only",
    AWS_REGION="us-east-1",
    RABBITMQ_URL="amqp://guest:guest@127.0.0.1:1",
    PYTHONPATH="",
)
redis = name + "-redis"
try:
    run(
        ["docker", "run", "--rm", "-d", "--name", redis, "-p", "127.0.0.1::6379", "redis:7-alpine"],
        stdout=subprocess.DEVNULL,
    )
    run(
        [
            "docker",
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            "-p",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_USER=fixture",
            "-e",
            "POSTGRES_PASSWORD=isolated-python-only",
            "-e",
            "POSTGRES_DB=authrail_test",
            "pgvector/pgvector:pg17",
        ],
        stdout=subprocess.DEVNULL,
    )
    for _ in range(100):
        if (
            subprocess.run(
                [
                    "docker",
                    "exec",
                    name,
                    "pg_isready",
                    "-U",
                    "fixture",
                    "-d",
                    "authrail_test",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
            and subprocess.run(
                ["docker", "exec", redis, "redis-cli", "ping"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
        ):
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("Disposable PostgreSQL or Redis unavailable")
    port = (
        subprocess.check_output(["docker", "port", name, "5432/tcp"], text=True)
        .strip()
        .rsplit(":", 1)[1]
    )
    redis_port = (
        subprocess.check_output(["docker", "port", redis, "6379/tcp"], text=True)
        .strip()
        .rsplit(":", 1)[1]
    )
    for key in list(env):
        if key.startswith("AUTHRAIL_"):
            env.pop(key)
    env["INTEGRATION_REDIS_URL"] = f"redis://127.0.0.1:{redis_port}/0"
    env["INTEGRATION_DATABASE_URL"] = (
        f"postgres://fixture:isolated-python-only@127.0.0.1:{port}/authrail_test"
    )
    with tempfile.TemporaryDirectory(prefix="authrail-python-connected-") as scratch:
        work = pathlib.Path(scratch)
        venv.EnvBuilder(with_pip=True).create(work / "venv")
        python = work / "venv/bin/python"
        run([str(python), "-m", "pip", "install", str(wheel)], stdout=subprocess.DEVNULL)
        env.update(
            AUTHRAIL_VERIFY_SIDECAR=str(sidecar_binary),
            AUTHRAIL_VERIFY_PYTHON_EXECUTABLE=str(python),
        )
        # The process group belongs only to this fixture; timeout cleanup cannot
        # leave its sidecar listening after the disposable database is removed.
        process = subprocess.Popen(
            [
                str(server / "node_modules/.bin/jest"),
                "--config",
                "jest.integration.config.ts",
                "--runInBand",
                "--runTestsByPath",
                "src/auth/test/integration/runtime-setup.integration-spec.ts",
                "--testNamePattern",
                "through the installed Python wheel|behind live Rail read permission",
                "--json",
                "--outputFile",
                str(work / "results.json"),
            ],
            cwd=server,
            env=env,
            start_new_session=True,
        )
        try:
            status = process.wait(timeout=240)
            if status:
                raise RuntimeError(f"Connected verification failed with exit code {status}")
            results = json.loads((work / "results.json").read_text())
            if results["numPassedTests"] != 2:
                raise RuntimeError("The installed wheel and Rail permission checks must both run.")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()

finally:
    subprocess.run(
        ["docker", "rm", "-f", name, redis], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
