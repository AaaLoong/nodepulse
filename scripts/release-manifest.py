"""Create a non-secret release manifest from staged software."""
import hashlib,json,pathlib,subprocess,sys
stage=pathlib.Path(sys.argv[1]);version=sys.argv[2]
def run(*args):return subprocess.check_output(args,text=True).strip()
files={p.relative_to(stage).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
       for p in sorted(stage.rglob('*')) if p.is_file() and p.name!='manifest.json'}
manifest={'version':version,'platform':'linux-amd64','supported_os':'Ubuntu 24.04',
 'git_commit':run('git','rev-parse','HEAD'),'git_dirty':bool(run('git','status','--porcelain')),
 'toolchain':{'rust':run('rustc','--version'),'go':run('go','version'),'node':run('node','--version')},
 'components':{'nodepulse':json.loads(run(str(stage/'bin/nodepulse'),'version')),
 'nodepulse_access':'see SHA256 and bundled corresponding source',
 'xray':run(str(stage/'bin/xray'),'version'),'hysteria':'v2.14.0'},
 'files_sha256':files}
manifest['components']['nodepulse'].pop('binary_path',None)
(stage/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
