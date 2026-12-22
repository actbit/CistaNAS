import ssl,base64,hashlib,http.client,json,os,pathlib,secrets,signal,socket,subprocess,threading,time
root=pathlib.Path(__file__).parent.resolve()
tls_dir=pathlib.Path(os.environ['QA_TLS_DIR'])
tls=ssl.create_default_context(cafile=str(tls_dir/'ca.pem'))
project=root/'app/src/CistaNAS.Web'
dll=project/'bin/Release/net10.0/CistaNAS.Web.dll'
data=root/('data-'+secrets.token_hex(4))
password='Qa9!'+secrets.token_hex(18)
signing_key=base64.b64encode(secrets.token_bytes(48)).decode()
token=None
port=None
server=None
octets={'Content-Type':'application/octet-stream'}
def request(method,path,body=None,headers=None):
    h={'Host':'localhost'}
    if token: h['Authorization']='Bearer '+token
    if isinstance(body,dict): body=json.dumps(body).encode(); h['Content-Type']='application/json'
    h.update(headers or {})
    with __import__('contextlib').closing(http.client.HTTPSConnection('127.0.0.1',port,timeout=60,context=tls)) as c:
        c.request(method,path,body,h)
        r=c.getresponse()
        return r.status,r.read(),{k.lower():v for k,v in r.getheaders()}
def expect(method,path,status,body=None,headers=None):
    code,b,h=request(method,path,body,headers)
    assert code in status,(method,path,status,code,b[:300])
    return b,h
def server_env(port, volume_id=None):
    e={**os.environ,'ASPNETCORE_URLS':f'https://127.0.0.1:{port}','ASPNETCORE_ENVIRONMENT':'Production',
       'CistaNas__DataRoot':str(data),'CistaNas__Storage__Provider':'local','CistaNas__Volume__ChunkStorage':'local',
       'CistaNas__Database__Provider':'sqlite','CistaNas__Database__ConnectionString':str(data/'cista.db'),
       'CistaNas__Network__SchemeMode':'https-redirect','ASPNETCORE_Kestrel__Certificates__Default__Path':str(tls_dir/'local.pfx'),
       'ASPNETCORE_Kestrel__Certificates__Default__Password':os.environ['QA_CERT_PASSWORD'],
       'CistaNas__Jwt__SigningKey':signing_key,'CistaNas__Backup__Enabled':'false','CistaNas__Volume__ChunkGcEnabled':'false'}
    mode=os.environ['QA_MODE']
    assert mode in ('sqlite-local','pg-seaweed')
    if mode=='pg-seaweed':
        if 'QA_PG' not in os.environ: raise RuntimeError('missing isolated PostgreSQL fixture')
        e.update({'CistaNas__Database__Provider':'postgresql','CistaNas__Database__ConnectionString':os.environ['QA_PG'],
              'CistaNas__Storage__Provider':'s3','CistaNas__Storage__RegionOrConnectionString':'us-east-1',
              'CistaNas__Storage__BucketOrContainer':'cistanas','CistaNas__Storage__EndpointOverride':'http://127.0.0.1:28333',
              'CistaNas__Volume__ChunkStorage':'auto'})
    if volume_id is not None:
        e.update({'ASPNETCORE_ENVIRONMENT':'E2eeCatalogRehearsal',
                  'CistaNas__Database__E2eeRehearsalVolume':'expiryproof',
                  'CistaNas__Database__E2eeRehearsalVolumeId':volume_id})
    return e
def start(label,volume_id=None, armed=False, binary=dll):
    global server,port,token
    token=None
    with socket.socket() as s: s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
    e=server_env(port,volume_id)
    e['CISTANAS_QA_CANONICAL_PASSWORDS']='1'
    if armed: e['CISTANAS_QA_REWRAP_MARKER']=str(root/'rewrap-boundary')
    with (root/(label+'.log')).open('w') as log:
        server=subprocess.Popen([str(root/'sdk/dotnet'),str(binary)],cwd=project,stdout=log,stderr=subprocess.STDOUT,env=e)
    await_ready()
def await_ready():
    global token
    token=None
    for _ in range(450):
        if server.poll() is not None: raise RuntimeError('server exited')
        try:
            if request('GET','/health')[0]==200: break
        except (OSError,http.client.HTTPException): pass
        time.sleep(.2)
    else: raise RuntimeError('health timeout')
    a={'username':'admin','password':password}
    if not json.loads(expect('GET','/api/v1/auth/has-users',(200,))[0])['hasUsers']:
        expect('POST','/api/v1/auth/setup',(200,),a)
    token=json.loads(expect('POST','/api/v1/auth/login',(200,),a)[0])['accessToken']
def stop():
    global server
    if server is not None:
        if server.poll() is None:
            server.terminate()
            try: server.wait(8)
            except subprocess.TimeoutExpired: server.kill(); server.wait()
        server=None
def terminate(*_): raise SystemExit(124)
signal.signal(signal.SIGTERM,terminate)
def file(vol,name): return f'/api/v1/files/{vol}/{name}'
def verify(vol,name,body,phase):
    actual,h=expect('GET',file(vol,name),(200,))
    assert actual==body and int(h['content-length'])==len(body),(vol,name,phase,len(actual))
    print(phase,vol,name,len(body),hashlib.sha256(actual).hexdigest(),flush=True)
    return h['etag']
import shutil
volumes=('fixtureone','fixturetwo')
inputs={'empty.bin':b'','boundary.bin':bytes((i*19+7)%256 for i in range(4097)),
        'multi.bin':bytes((i*31+11)%256 for i in range(4194305))}
try:
    assert os.environ['QA_HEAD']=='b9b0122c9ad668efd5291044ccef296e5b49207b'
    assert dll.is_file()
    start('166-live',armed=True)
    using_old=password
    replacement='Qa9!'+secrets.token_hex(20)
    before={}
    for volume in volumes:
        payload={'name':volume,'username':'admin','password':using_old,'encrypted':True}
        b,_=expect('POST','/api/v1/volumes',(201,),payload)
        info=json.loads(b)
        if not info.get('isMounted',False):
            expect('POST',f'/api/v1/volumes/{volume}/mount',(200,),{'password':using_old})
        for name,body in inputs.items():
            expect('PUT',file(volume,name),(200,201,204),body,{'Content-Type':'application/octet-stream','If-None-Match':'*'})
            before[volume,name]=verify(volume,name,body,'before')
        expect('POST',f'/api/v1/volumes/{volume}/lock',(204,))
    errors=[]
    def change():
        try:
            errors.append(request('POST','/api/v1/auth/change-password',{'oldPassword':using_old,'newPassword':replacement})[0])
        except (OSError,http.client.HTTPException):
            errors.append('disconnected')
    worker=threading.Thread(target=change,daemon=True)
    worker.start()
    for _ in range(400):
        if (root/'rewrap-boundary').is_file(): break
        assert worker.is_alive(), 'password change exited before marker'
        time.sleep(.05)
    else: raise AssertionError('no precommit marker')
    server.kill()
    server.wait(10)
    worker.join(10)
    assert errors==['disconnected'], errors
    stop()
    start('166-old-after-atomic-crash')
    assert request('POST','/api/v1/auth/login',{'username':'admin','password':replacement})[0]==401
    for vol in volumes:
        assert request('POST',f'/api/v1/volumes/{vol}/mount',{'password':replacement})[0]==400
        expect('POST',f'/api/v1/volumes/{vol}/mount',(200,),{'password':using_old})
        for name,body in inputs.items():
            assert verify(vol,name,body,'old-after-precommit-crash')==before[vol,name]
        expect('POST',f'/api/v1/volumes/{vol}/lock',(204,))
    expect('POST','/api/v1/auth/change-password',(200,),{'oldPassword':using_old,'newPassword':replacement})
    assert request('GET','/api/v1/volumes')[0]==401
    stop()
    password=replacement
    start('166-new-after-atomic-commit')
    assert request('POST','/api/v1/auth/login',{'username':'admin','password':using_old})[0]==401
    for vol in volumes:
        assert request('POST',f'/api/v1/volumes/{vol}/mount',{'password':using_old})[0]==400
        expect('POST',f'/api/v1/volumes/{vol}/mount',(200,),{'password':replacement})
        for name,body in inputs.items():
            assert verify(vol,name,body,'new-after-commit')==before[vol,name]
    print('PASS E2E-166 isolated actual HTTPS: old login/mount after kill, new login/mount after retry, six hashes and ETags preserved',flush=True)
finally:
    stop()
    if data.exists(): shutil.rmtree(data)
