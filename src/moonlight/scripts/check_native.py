"""Build the Linux-only unit tests into toolchain/check. No vehicle or network access."""
from pathlib import Path
import argparse, os, platform, subprocess, sys

root = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--run', action='store_true', help='also execute on a compatible Linux x86_64 host')
    opts = parser.parse_args()
    if opts.run and (sys.platform != 'linux' or platform.machine() not in ('amd64','x86_64')):
        parser.error('--run needs a Linux x86_64 development host')
    target = root/'toolchain/check'
    target.mkdir(exist_ok=True, parents=True)
    include = root/'toolchain/sysroot/usr/include'
    if not (include/'X11/Xlib.h').exists():
        parser.error('Run scripts/fetch_sysroot.py or scripts/build.py --fetch first')
    zig = os.environ.get('ZIG')
    cmd = ([zig,'cc','-target','x86_64-linux-gnu.2.28','-mcpu=baseline'] if zig
           else [os.environ.get('CC','cc'),'-march=x86-64'])
    cmd += ['-std=gnu11','-O2','-D_GNU_SOURCE','-fno-strict-aliasing','-fcf-protection=none',
            '-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-Wl,-z,relro,-z,now',
            '-fPIE','-pie','-Wall','-Wextra','-Wno-unused-parameter','-I',root/'src']
    for suffix in ('','x86_64-linux-gnu','pipewire-0.3','spa-0.2'):
        cmd += ['-isystem',include/suffix]
    for test in ('native_queue','native_pad','native_display'):
        out = target/test
        subprocess.run([*cmd,root/'tests'/(test+'.c'),'-ldl','-lm','-lpthread','-s','-o',out],
                       cwd=root, check=True)
        print('compiled',test,flush=True)
        if opts.run:
            subprocess.run([out],cwd=target,check=True,timeout=30)

if __name__=='__main__':
    main()
