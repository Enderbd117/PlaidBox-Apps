"""Build the native Moonlight worker. Linux cc or Zig cross compiler, no ARM/AVX requirement."""
from pathlib import Path
import os,sys,subprocess as sp,shutil

ROOT=Path(__file__).resolve().parents[1]
C=ROOT/'toolchain/core'
OUT=ROOT.parents[1]/'apps/moonlight.stream/bin/moonlight-core'
OUT.parent.mkdir(exist_ok=True,parents=True)
zig=os.environ.get('ZIG')
tool=[zig,'cc','-target','x86_64-linux-gnu.2.28','-mcpu=baseline'] if zig else [os.environ.get('CC','cc'),'-march=x86-64','-mtune=generic']
flags=['-std=gnu11','-DNDEBUG','-D_GNU_SOURCE','-Wno-macro-redefined','-O2','-fno-strict-aliasing','-fstack-protector-strong','-fPIE','-pie','-fvisibility=hidden','-Wl,-z,relro,-z,now','-Wl,--gc-sections','-ffunction-sections','-fdata-sections','-s']
flags+=['-DHAS_'+n+'=1' for n in 'SOCKLEN_T POLL FCNTL IOCTL INET_PTON INET_NTOP MSGHDR_FLAGS GETADDRINFO GETNAMEINFO GETHOSTBYNAME_R GETHOSTBYADDR_R'.split()]
for k in ['src','nanors','nanors/deps','nanors/deps/obl','enet/include']:flags+=['-I',str(C/k)]
sources=[ROOT/'src/worker.c',*sorted((C/'src').glob('*.c')),*[p for p in sorted((C/'enet').glob('*.c')) if p.name!='win32.c'],C/'nanors/rs.c',C/'nanors/deps/obl/oblas_common.c',C/'nanors/deps/obl/oblas_lite.c']
flags+=['-fcf-protection=none']
sources.insert(1,ROOT/'src/compat.c')
sources[1:1]=sorted((ROOT/'src').glob('native_*.c'))
lib=['-lcrypto','-lssl','-lexpat','-lopus']
sysroot=ROOT/'toolchain/sysroot'
if zig:
    # Zig 0.14 lacks libgcc's runtime CPU dispatch. Use the upstream portable
    # reference FEC implementation for this cross-build, keeping vendor intact.
    simd=ROOT/'toolchain/oblas_lite.c'
    simd.write_bytes(sources[-1].read_bytes().replace(b'defined(OBLAS_ARCH_X86)',b'0'))
    sources[-1]=simd
    for k in ('usr/include','usr/include/x86_64-linux-gnu'):flags+=['-isystem',str(sysroot/k)]
    lib=[]
    for pattern in ('libcrypto.so.3','libssl.so.3','libexpat.so.1.*','libopus.so.0.*'):
        found=sorted(sysroot.rglob(pattern))
        if len(found)!=1:
            raise SystemExit('Expected one '+pattern+' in toolchain/sysroot. Run scripts/fetch_sysroot.py in a clean tree.')
        lib.append(str(found[0]))
elif (sysroot/'usr/include/x86_64-linux-gnu/libavcodec/avcodec.h').exists():
    for k in ('usr/include','usr/include/x86_64-linux-gnu'):flags+=['-isystem',str(sysroot/k)]
for rel in ('pipewire-0.3','spa-0.2'):
    path=sysroot/'usr/include'/rel
    flags+=['-isystem',str(path if path.exists() else Path('/usr/include')/rel)]
sp.run([*tool,*flags,*map(str,sources),*lib,'-lm','-lpthread','-ldl','-o',str(OUT)],check=True,cwd=ROOT)
print(OUT.name,OUT.stat().st_size)
