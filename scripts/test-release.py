"""Runs inside disposable Ubuntu24 container; no production network or files."""
import hashlib,http.cookiejar,json,os,pathlib,re,ssl,sqlite3,subprocess,time,urllib.request,urllib.error
qa=pathlib.Path('/qa-results');qa.mkdir(exist_ok=True)
report={'passed':False,'scope':'Fresh Ubuntu24.04 container, verified bundle, test CA, --no-start plus manual processes'}
procs=[];logs=[]
def command(args,expect=0,stdin=None):
    p=subprocess.run(args,input=stdin,capture_output=True,text=True,timeout=90)
    if p.returncode!=expect:
        raise RuntimeError('Command '+str(args[:3])+' returned '+str(p.returncode)+': '+(p.stderr+p.stdout)[-2500:])
    return p
def hashfile(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def wait(check,label):
    for _ in range(80):
        try:
            result=check()
            if result:return result
        except (OSError,urllib.error.URLError):pass
        time.sleep(.15)
    raise RuntimeError('Timeout: '+label)
def spawn(args,name,env=None):
    f=(qa/(name+'.log')).open('w');logs.append(f)
    p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,env=env);procs.append(p);return p
try:
    certs=pathlib.Path('/test-certs');certs.mkdir(mode=0o700)
    command(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=NodePulse QA Root',
             '-keyout',str(certs/'ca.key'),'-out',str(certs/'ca.crt')])
    command(['openssl','req','-newkey','rsa:2048','-nodes','-subj','/CN=node.example.com',
             '-keyout',str(certs/'key.pem'),'-out',str(certs/'leaf.csr')])
    (certs/'extensions.cnf').write_text('subjectAltName=DNS:node.example.com\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    command(['openssl','x509','-req','-in',str(certs/'leaf.csr'),'-CA',str(certs/'ca.crt'),'-CAkey',str(certs/'ca.key'),
             '-CAcreateserial','-days','1','-extfile',str(certs/'extensions.cnf'),'-out',str(certs/'leaf.pem')])
    (certs/'fullchain.pem').write_bytes((certs/'leaf.pem').read_bytes()+(certs/'ca.crt').read_bytes())
    pathlib.Path('/usr/local/share/ca-certificates/nodepulse-qa.crt').write_bytes((certs/'ca.crt').read_bytes())
    command(['update-ca-certificates'])
    pathlib.Path('/etc/hosts').open('a').write('\n127.0.0.1 node.example.com\n')
    installer='/release/install.sh'
    args=['bash',installer,'--bundle','/release/nodepulse-v1.0.0-linux-amd64.tar.gz','--domain','node.example.com',
          '--cert',str(certs/'fullchain.pem'),'--key',str(certs/'key.pem'),'--no-start']
    result=command(args);(qa/'install.log').write_text(result.stdout+result.stderr)
    report['installer_exit']=result.returncode
    cfgpath=pathlib.Path('/etc/nodepulse/config.json');cfg=json.loads(cfgpath.read_text())
    info=pathlib.Path('/etc/nodepulse/install-info.txt').read_text()
    password=next(x.split(': ',1)[1] for x in info.splitlines() if x.startswith('Admin Password: '))
    assert len(password)>=12 and password not in result.stdout+result.stderr
    assert password not in cfgpath.read_text()
    assert os.stat('/etc/nodepulse/install-info.txt').st_mode & 0o777==0o600
    assert os.stat(cfgpath).st_mode & 0o777==0o600
    con=sqlite3.connect(cfg['db_path'])
    counts={table:con.execute('SELECT count(*) FROM '+table).fetchone()[0] for table in ['users','clients','inbounds']}
    assert counts=={'users':0,'clients':0,'inbounds':2},counts
    assert not pathlib.Path(cfg['hysteria_config_path']).exists()
    rows=con.execute('SELECT protocol,settings_json FROM inbounds').fetchall()
    settings={p:json.loads(s) for p,s in rows}
    assert settings['hysteria2']['stats_secret'] and len(settings['hysteria2']['stats_secret'])>=20
    assert settings['vless-reality']['private_key']
    assert 'node.example.com'==cfg['public_host']
    con.close()
    report['fresh_data_counts']=counts;report['random_credentials_private']=True;report['hy2_without_clients_stopped']=True
    before={'cfg':hashfile(cfgpath),'db':hashfile(cfg['db_path']),'info':hashfile('/etc/nodepulse/install-info.txt')}
    repeat=subprocess.run(args,capture_output=True,text=True,timeout=20)
    assert repeat.returncode!=0 and 'refusing to overwrite' in repeat.stderr+repeat.stdout
    assert before=={'cfg':hashfile(cfgpath),'db':hashfile(cfg['db_path']),'info':hashfile('/etc/nodepulse/install-info.txt')}
    report['repeat_install_refused_without_changes']=True
    init_again=subprocess.run(['/usr/local/bin/nodepulse','init','--domain','node.example.com','--cert',str(certs/'fullchain.pem'),
       '--key',str(certs/'key.pem'),'--password-stdin'],input=password+'\n',capture_output=True,text=True,timeout=20)
    assert init_again.returncode!=0 and password not in init_again.stdout+init_again.stderr
    report['repeat_init_refused']=True
    command(['/usr/local/bin/xray','run','-test','-c',cfg['xray_config_path']])
    command(['nginx','-t'])
    unitcheck=command(['systemd-analyze','verify','/etc/systemd/system/nodepulse.service',
        '/etc/systemd/system/nodepulse-access.service','/etc/systemd/system/xray.service','/etc/systemd/system/hysteria-server.service'])
    report['unit_syntax_verified']=True
    spawn(['/usr/local/bin/nodepulse-access'],'analytics')
    env=dict(os.environ);env['XRAY_ACCESS_STATS_DIR']='/var/lib/nodepulse/access-analytics/spool'
    spawn(['/usr/local/bin/xray','run','-config',cfg['xray_config_path']],'xray',env)
    spawn(['/usr/local/bin/nodepulse','serve','--config',str(cfgpath)],'nodepulse')
    spawn(['nginx','-g','daemon off;'],'nginx')
    wait(lambda:pathlib.Path('/var/lib/nodepulse/access-analytics/analytics.sock').exists(),'analytics socket')
    ctx=ssl.create_default_context();jar=http.cookiejar.CookieJar()
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),urllib.request.HTTPCookieProcessor(jar))
    base='https://node.example.com:8443'+cfg['admin_base_path']
    def fetch(path,body=None):
        data=None if body is None else json.dumps(body).encode()
        req=urllib.request.Request(base+path,data=data,headers={'Content-Type':'application/json','Origin':'https://node.example.com:8443'})
        try:
            with opener.open(req,timeout=8) as res:return res.status,res.headers,res.read()
        except urllib.error.HTTPError as res:return res.code,res.headers,res.read()
    status,headers,html=wait(lambda:fetch('/'),'HTTPS panel')
    assert status==200 and b'id="root"' in html and b'__BASE_PATH__' not in html
    assert fetch('/api/overview')[0]==401
    status,headers,body=fetch('/api/auth/login',{'username':'admin','password':password})
    if status!=200:raise RuntimeError('Login status '+str(status)+' '+body.decode()[:500])
    assert any(c.name=='np_session' and c.secure for c in jar)
    status,headers,body=fetch('/api/overview');assert status==200
    overview=json.loads(body);assert len(overview['inbounds'])==2
    status,_,body=fetch('/api/stats/access-analytics')
    assert status==200,(status,body[:500])
    assets=re.findall(r'(?:src|href)=["\']([^"\']+/assets/[^"\']+)["\']',html.decode())
    assert assets
    for asset in assets:
        with opener.open('https://node.example.com:8443'+asset,timeout=8) as res:assert res.status==200 and len(res.read())>0
    report['https_login_secure_cookie_and_assets']=True;report['anonymous_api_denied']=True;report['analytics_api']=True
    report['actual_processes_alive']=all(p.poll() is None for p in procs)
    assert report['actual_processes_alive']
    report['passed']=True
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    for f in logs:f.close()
    report['processes_cleaned']=all(p.poll() is not None for p in procs)
    (qa/'smoke.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report))
