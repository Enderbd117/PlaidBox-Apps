"""Fetch verified Linux headers and link-time libraries. Never installs system packages."""
import hashlib, io, json, re, sys, tarfile, urllib.request
from pathlib import Path, PurePosixPath

BASE = Path(__file__).resolve().parents[1]
KIT = BASE / 'toolchain'
CACHE = KIT / 'deb'
DEST = KIT / 'sysroot'
if (KIT / 'py-build').is_dir():
    sys.path.append(str(KIT / 'py-build'))

def package(d):
    name = d['Filename']
    cache = CACHE / Path(name).name
    url = d.get('Mirror', 'https://deb.debian.org/debian/') + name
    size = int(d['Size'])
    if cache.exists():
        payload = cache.read_bytes()
    else:
        with urllib.request.urlopen(url, timeout=75) as r:
            payload = r.read(size + 1)
    if len(payload) != size or hashlib.sha256(payload).hexdigest() != d['SHA256']:
        raise ValueError(f'File check failed for {cache.name}')
    if not cache.exists():
        cache.write_bytes(payload)
    return payload

def data_member(b):
    if not b.startswith(b'!<arch>\n'):
        raise ValueError('expected a Debian package')
    f = io.BytesIO(b)
    f.seek(8)
    while header := f.read(60):
        size = int(header[48:58])
        if header.startswith(b'data.tar'):
            chunk = f.read(size)
            if header.startswith(b'data.tar.zst'):
                import zstandard
                with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(chunk)) as z:
                    chunk = z.read(128 << 20)
            return tarfile.open(fileobj=io.BytesIO(chunk), mode='r:*')
        f.seek(size + (size & 1), 1)
    raise ValueError('missing data.tar')

def extract(ar):
    for t in ar:
        p = PurePosixPath(t.name)
        if not t.isfile() or p.is_absolute() or '..' in p.parts or not re.fullmatch(r'[a-zA-Z0-9_+./-]+',p.as_posix()):
            continue
        if p.parts[:2] != ('usr', 'include') and not (
            p.parts[:-1] in {('usr', 'lib', 'x86_64-linux-gnu'), ('lib', 'x86_64-linux-gnu')} and
            re.fullmatch(r'lib(ssl|crypto|opus|expat)\.so(\.\d+)+', p.name)):
            continue
        dest = DEST.joinpath(*p.parts)
        if dest.resolve() != dest:
            raise ValueError('unexpected symlink in build directory')
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(ar.extractfile(t).read())

if __name__ == '__main__':
    CACHE.mkdir(exist_ok=True,parents=True)
    packages = json.loads(Path(__file__).with_name('build-packages.json').read_text('utf-8'))
    for desc in packages.values():
        with data_member(package(desc)) as archive:
            extract(archive)
        print('verified',desc['Package'],desc['Version'])
