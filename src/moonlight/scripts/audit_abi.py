"""Check only this project's two Linux executables against the PlaidBox x86-64 baseline."""
import hashlib, json, os, re, subprocess, sys
from pathlib import Path

base = Path(__file__).resolve().parents[1]
sys.path.append(str(base/'toolchain/py-build'))
from elftools.elf.elffile import ELFFile
from iced_x86 import Decoder, EncodingKind

def must(condition, text):
    if not condition:
        raise ValueError(text)

def inspect(name):
    target = base.parents[1] / 'apps/moonlight.stream/bin' / name
    report = dict(sha256=hashlib.sha256(target.read_bytes()).hexdigest())
    with target.open('rb') as f:
        elf=ELFFile(f)
        must(elf.elfclass==64 and elf['e_machine']=='EM_X86_64' and elf.little_endian, 'Expected Linux x86-64')
        dyn=elf.get_section_by_name('.dynamic')
        report['libraries']=[t.needed for t in dyn.iter_tags('DT_NEEDED')] if dyn else []
        if name=='moonlight-core':
            versions=elf.get_section_by_name('.gnu.version_r')
            names=sorted({v.name for _,aux in versions.iter_versions() for v in aux})
            report['required_symbol_versions']=names
            high=max(tuple(int(i) for i in v[6:].split('.')) for v in names if re.fullmatch(r'GLIBC_\d+(\.\d+)+',v))
            report['max_glibc']='.'.join(map(str,high))
            must(high <= (2,34), 'C worker GLIBC requirements exceed the project baseline')
            count=0
            for section in elf.iter_sections():
                if section['sh_flags'] & 4:
                    for ins in Decoder(64,section.data(),ip=section['sh_addr']):
                        if ins.encoding in (EncodingKind.VEX, EncodingKind.EVEX, EncodingKind.XOP):
                            count+=1
            report['vector_prefix_count']=count
            must(count==0, 'unexpected AVX-family instructions')
        else:
            must(not report['libraries'] and elf.get_section_by_name('.interp') is None, 'companion must be static')
            build=subprocess.check_output([os.getenv('GO','go'),'version','-m',target],text=True,encoding='utf-8')
            for setting in ['GOOS=linux','GOARCH=amd64','GOAMD64=v1','CGO_ENABLED=0']:
                must(setting in build, 'missing '+setting)
            must('qemulab' not in build, 'unexpected test build tag')
            report['build']=['GOOS=linux','GOARCH=amd64','GOAMD64=v1','CGO_ENABLED=0']
    return report

if __name__=='__main__':
    print(json.dumps({name:inspect(name) for name in ('moonlight-core','moonlightd')},indent=2))
