"""Fetch pinned Moonlight sources. Never unpack an entire upstream archive."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import re
import tarfile
import urllib.request

KIT = Path(__file__).resolve().parents[1] / "toolchain"
CACHE = KIT / "downloads"
ROOT = KIT / "core"


def read_package(dep):
    repo, version = dep["repo"], dep["commit"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[a-f0-9]{40}", version):
        raise ValueError("Invalid repository or commit")
    path = CACHE / f"{repo.split('/')[1]}-{version}.tar.gz"
    limit = 6 * 1024 * 1024
    if path.is_file():
        with path.open("rb") as f:
            data = f.read(limit + 1)
    else:
        url = f"https://codeload.github.com/{repo}/tar.gz/{version}"
        with urllib.request.urlopen(url, timeout=60) as f:
            data = f.read(limit + 1)
    if len(data) > limit or hashlib.sha256(data).hexdigest() != dep["sha256"]:
        raise ValueError(f"Archive verification failed for {repo} at {version}")
    if not path.exists():
        path.write_bytes(data)
    return data


def fetch():
    CACHE.mkdir(parents=True, exist_ok=True)
    ROOT.mkdir(exist_ok=True)
    manifest = json.loads(Path(__file__).with_name("core-sources.json").read_text("utf-8"))
    wanted = set()
    for dep in manifest:
        if dep["folder"] not in (".", "enet", "nanors"):
            raise ValueError("Unexpected source directory")
        todo = set(dep["files"])
        folder = ROOT / dep["folder"]
        with tarfile.open(fileobj=io.BytesIO(read_package(dep)), mode="r:gz") as archive:
            for member in archive:
                name = member.name.partition("/")[2]
                if name not in todo:
                    continue
                path = PurePosixPath(name)
                dst = folder / path
                if (not member.isfile() or member.size > 4 * 1024 * 1024 or
                        not re.fullmatch(r"[A-Za-z0-9_./-]+", name) or
                        path.is_absolute() or ".." in path.parts or dst.resolve() != dst):
                    raise ValueError(f"Unsafe source entry {name}")
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(archive.extractfile(member).read())
                todo.remove(name)
                wanted.add(dst)
        if todo:
            raise ValueError(f"Missing files for {dep['repo']}: {sorted(todo)}")
        print("verified", dep["repo"], dep["commit"])
    extra = [p for p in ROOT.rglob("*") if p.is_file() and p not in wanted]
    if extra:
        raise ValueError("Unexpected files in toolchain/core. Use a clean build directory.")


if __name__ == "__main__":
    fetch()
