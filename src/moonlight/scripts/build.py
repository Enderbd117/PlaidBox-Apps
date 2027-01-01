"""Build Moonlight against the same baseline as PlaidBox-Apps."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]
APP = REPO / "apps" / "moonlight.stream"
SERVICE = ROOT / "src" / "companion"
GO = os.environ.get("GO", "go")
PYTHON = [sys.executable, "-B", "-X", "utf8"]


def run(*command, cwd=ROOT, env=None):
    subprocess.run(command, check=True, cwd=cwd, env=env)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fetch", action="store_true", help="Fetch pinned source and build dependencies")
    parser.add_argument("--test", action="store_true", help="Run the Go and Node test suites")
    parser.add_argument("--audit", action="store_true", help="Audit the native worker and the service")
    args = parser.parse_args()
    env = dict(os.environ, CGO_ENABLED="0", GOWORK="off", GOFLAGS="-buildvcs=false", GOTOOLCHAIN="local")
    for var in ("GOOS", "GOARCH", "ML_QEMU_FIXTURE"):
        env.pop(var, None)
    if args.fetch:
        run(*PYTHON, "scripts/fetch_core.py")
        run(*PYTHON, "scripts/fetch_sysroot.py")
        run(GO, "mod", "download", cwd=SERVICE, env=env)
        run(GO, "mod", "verify", cwd=SERVICE, env=env)
        # Match the offline source distribution and keep subsequent builds offline.
        if not (SERVICE / "vendor").exists():
            run(GO, "mod", "vendor", cwd=SERVICE, env=env)
    if not (ROOT / "toolchain/core/src/Limelight.h").is_file():
        parser.error("Missing Moonlight core. Run with --fetch first.")
    if args.test:
        run(GO, "test", "-mod=vendor", "-count=1", "./...", cwd=SERVICE, env=env)
        run(GO, "vet", "-mod=vendor", "./...", cwd=SERVICE, env=env)
        for script in sorted((APP / "http").glob("*.js")):
            run("node", "--check", script)
        run("node", "--test", *sorted((ROOT / "tests").glob("*.test.js")))
    run(*PYTHON, "scripts/build_core.py")
    target = APP / "bin" / "moonlightd"
    run(GO, "build", "-mod=vendor", "-trimpath", "-ldflags=-s -w -buildid=",
        "-o", target, ".", cwd=SERVICE, env=dict(env, GOOS="linux", GOARCH="amd64", GOAMD64="v1"))
    if args.audit:
        run(*PYTHON, "scripts/audit_abi.py")


if __name__ == "__main__":
    main()
