"""Bundle installed dependency license notices; no user or production files."""
import json,pathlib,shutil,subprocess,sys
dest=pathlib.Path(sys.argv[1]);xray=pathlib.Path(sys.argv[2]);root=pathlib.Path(__file__).resolve().parents[1]
entries=[]
def collect(directory,label,declared=''):
    directory=pathlib.Path(directory);out=dest/'dependencies'/label
    files=[p for p in directory.iterdir() if p.is_file() and p.name.lower().startswith(('license','licence','notice','copying','copyright'))] if directory.is_dir() else []
    for p in files:
        out.mkdir(parents=True,exist_ok=True);shutil.copy2(p,out/p.name)
    entries.append({'package':label,'declared_license':declared,'notice_files':[p.name for p in files]})
meta=json.loads(subprocess.check_output(['cargo','metadata','--locked','--format-version','1'],cwd=root,text=True))
for p in meta['packages']:
    if p.get('source'):
        collect(pathlib.Path(p['manifest_path']).parent,'rust-'+p['name']+'-'+p['version'],p.get('license',''))
for p in (root/'frontend/node_modules').glob('**/package.json'):
    try:d=json.loads(p.read_text())
    except (ValueError,OSError):continue
    name=d.get('name')
    if not name:continue
    collect(p.parent,'npm-'+name.replace('/','_').replace('@','')+'-'+d.get('version','unknown'),d.get('license',''))
for work,prefix in [(root/'access-analytics','go-analytics'),(xray,'go-xray')]:
    stream=subprocess.check_output(['go','list','-m','-json','all'],cwd=work,text=True)
    dec=json.JSONDecoder()
    while stream.strip():
        stream=stream.lstrip();item,end=dec.raw_decode(stream);stream=stream[end:]
        if item.get('Main'):continue
        if item.get('Dir'):collect(item['Dir'],prefix+'-'+item['Path'].replace('/','_')+'-'+item.get('Version',''))
(dest/'dependencies.json').write_text(json.dumps(entries,ensure_ascii=False,indent=2)+'\n')
