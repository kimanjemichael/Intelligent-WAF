"""Separate public proxy and authenticated management plane."""
import os,secrets,time,uuid,hashlib,json,asyncio
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime,timezone
from contextlib import asynccontextmanager
from urllib.parse import urlsplit
import httpx
from fastapi import FastAPI,Request,HTTPException,Depends
from fastapi.responses import JSONResponse,HTMLResponse,StreamingResponse,Response
from starlette.concurrency import run_in_threadpool
from .engine import Models,decide
from .store import Store
HOP={'connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade'}
def now():return datetime.now(timezone.utc).isoformat()
@dataclass
class Config:
    upstream:str='http://127.0.0.1:3000'
    mode:str='shadow'
    token:str=''
    db:str='data/events.sqlite3'
    models:str='models'
    max_body:int=1048576
    retention:int=10000
    @classmethod
    def env(cls):
        return cls(upstream=os.getenv('WAF_UPSTREAM','http://127.0.0.1:3000'),mode=os.getenv('WAF_MODE','shadow'),token=os.getenv('WAF_ADMIN_TOKEN',''),db=os.getenv('WAF_DB','data/events.sqlite3'),models=os.getenv('WAF_MODELS','models'))

def filtered(raw, extra=()):
    connection={v.strip().lower() for k,val in raw if k.lower()==b'connection' for v in val.decode('latin1').split(',')}
    excluded=HOP|connection|set(extra)
    return [(k,v) for k,v in raw if k.decode('latin1').lower() not in excluded]

def create_apps(config=None, transport=None):
    cfg=config or Config.env()
    u=urlsplit(cfg.upstream)
    if u.scheme not in ('http','https') or not u.hostname or u.username or u.query or u.fragment or u.path not in ('','/'):
        raise ValueError('Upstream must be one fixed HTTP(S) origin without credentials or path')
    if cfg.mode not in ('shadow','enforce'):raise ValueError('Mode must be shadow or enforce')
    if len(cfg.token)<32:raise ValueError('Set WAF_ADMIN_TOKEN to a random secret of at least 32 characters')
    Path(cfg.db).parent.mkdir(parents=True,exist_ok=True)
    state={'client':None,'store':None,'models':None,'ready':False}
    @asynccontextmanager
    async def lifespan(app):
        state['store']=Store(cfg.db,cfg.retention);state['models']=Models(cfg.models)
        state['client']=httpx.AsyncClient(timeout=httpx.Timeout(15,connect=5),follow_redirects=False,trust_env=False,transport=transport,limits=httpx.Limits(max_connections=50,max_keepalive_connections=20))
        state['ready']=True
        yield
        state['ready']=False
        await state['client'].aclose();state['store'].close()
    proxy=FastAPI(docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
    admin=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    def auth(request:Request):
        if not secrets.compare_digest(request.headers.get('authorization',''), 'Bearer '+cfg.token):
            raise HTTPException(401,'A valid administrator token is required')
        if not state['ready']:raise HTTPException(503,'Proxy not ready')
    @proxy.api_route('/{path:path}',methods=['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','TRACE','CONNECT'])
    async def forward(request:Request,path:str):
        start=time.perf_counter();id=uuid.uuid4().hex
        if request.method in ('CONNECT','TRACE') or request.headers.get('upgrade'):
            return JSONResponse({'error':'unsupported_protocol','request_id':id},status_code=405)
        if request.headers.get('content-encoding','identity').lower()!='identity':
            return JSONResponse({'error':'encoded_request_body_not_supported','request_id':id},status_code=415)
        body=bytearray()
        try:
            async for part in request.stream():
                body.extend(part)
                if len(body)>cfg.max_body:return JSONResponse({'error':'request_body_limit','request_id':id},status_code=413)
        except Exception:return JSONResponse({'error':'incomplete_request_body'},status_code=400)
        raw_path=request.scope.get('raw_path',b'/')
        query=request.scope.get('query_string',b'')
        target=raw_path+(b'?'+query if query else b'')
        row={'method':request.method,'url':'http://request.local'+target.decode('ascii',errors='replace'),'body':bytes(body).decode('utf-8',errors='replace'),'body_text_available':True,'headers':list(request.headers.items())}
        d=await run_in_threadpool(decide,row,state['models'])
        if body and (b'\x00' in body or 'multipart/' in request.headers.get('content-type','').lower()):
            d['reasons'].append({'rule':'PARTIAL_BODY_COVERAGE','component':'body','explanation':'Binary or multipart content is not fully parsed.'})
            if d['decision']=='ALLOW':d['decision']='ALERT'
        event={'id':id,'at':now(),'method':request.method,'path_sha256':hashlib.sha256(raw_path).hexdigest(),'query_bytes':len(query),'body_bytes':len(body),'mode':cfg.mode,**d}
        blocked=cfg.mode=='enforce' and d['decision']=='BLOCK'
        event['effective_action']='BLOCK' if blocked else ('ALERT' if d['decision']!='ALLOW' else 'ALLOW')
        event['inspection_ms']=round((time.perf_counter()-start)*1000,3)
        event['status']=403 if blocked else None
        # Audit persistence is a prerequisite for forwarding, even in shadow mode.
        try:await run_in_threadpool(state['store'].add,event)
        except Exception:return JSONResponse({'error':'audit_unavailable','request_id':id},status_code=503)
        if blocked:return JSONResponse({'error':'blocked_by_waf','request_id':id,'policy':d['policy_version']},status_code=403,headers={'X-WAF-Request-ID':id})
        headers=filtered(request.scope['headers'],{'host','content-length','x-waf-request-id','x-waf-test-id','forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto'})
        headers=[(k,v) for k,v in headers if not k.lower().startswith(b'x-waf-')]
        headers.extend([(b'x-waf-request-id',id.encode()),(b'x-waf-test-id',id.encode())])
        # Construct the origin separately: an inbound //host path cannot change the destination.
        url=httpx.URL(cfg.upstream).copy_with(raw_path=target)
        try:
            req=httpx.Request(request.method,url,headers=headers,content=bytes(body))
            upstream=await state['client'].send(req,stream=True)
            state['client'].cookies.clear()  # Never carry one visitor's cookies to another.
        except httpx.TimeoutException:
            await run_in_threadpool(state['store'].finish,id,504,round((time.perf_counter()-start)*1000,3))
            return JSONResponse({'error':'upstream_timeout','request_id':id},status_code=504)
        except httpx.HTTPError:
            await run_in_threadpool(state['store'].finish,id,502,round((time.perf_counter()-start)*1000,3))
            return JSONResponse({'error':'upstream_unavailable','request_id':id},status_code=502)
        async def stream():
            try:
                async for chunk in upstream.aiter_raw():yield chunk
            finally:
                await upstream.aclose()
                await run_in_threadpool(state['store'].finish,id,upstream.status_code,round((time.perf_counter()-start)*1000,3))
        response=StreamingResponse(stream(),status_code=upstream.status_code)
        response.raw_headers=filtered(upstream.headers.raw,{'x-waf-request-id'})+[(b'x-waf-request-id',id.encode())]
        return response
    @admin.get('/healthz')
    def health():return JSONResponse({'ready':state['ready']},status_code=200 if state['ready'] else 503)
    @admin.get('/',response_class=HTMLResponse)
    def dashboard():return Path(__file__).with_name('dashboard.html').read_text()
    @admin.get('/api/status',dependencies=[Depends(auth)])
    def status():
        return {'version':'0.1.0','mode':cfg.mode,'ml_enforcement':False,'model_status':('degraded' if state['models'].error else ('demo_shadow' if state['models'].items else 'not_loaded')),'retention_events':cfg.retention,'policy':'context-policy-0.1'}
    @admin.get('/api/events',dependencies=[Depends(auth)])
    def events(limit:int=100):return state['store'].events(max(1,min(limit,500)))
    @admin.get('/api/reviews',dependencies=[Depends(auth)])
    def reviews():return state['store'].reviews()
    @admin.post('/api/reviews',dependencies=[Depends(auth)])
    async def review(request:Request):
        # Cap before JSON parsing; review notes must never contain secrets or raw payloads.
        data=bytearray()
        async for part in request.stream():
            data.extend(part)
            if len(data)>4096:raise HTTPException(413,'Review too large')
        try:
            v=json.loads(data);id=v['event_id'];label=v['label'];note=v.get('note','')
            if not isinstance(id,str) or label not in ('benign','malicious','uncertain') or not isinstance(note,str) or len(note)>500:raise ValueError()
        except Exception:raise HTTPException(400,'Invalid review')
        if not state['store'].review(id,label,note,now()):raise HTTPException(404,'Event not retained')
        return {'saved':True,'automatically_retrained':False}
    return proxy,admin

async def serve():
    import uvicorn
    proxy,admin=create_apps()
    a=uvicorn.Server(uvicorn.Config(proxy,host='0.0.0.0',port=8080,access_log=False,proxy_headers=False))
    b=uvicorn.Server(uvicorn.Config(admin,host='0.0.0.0',port=9000,access_log=False,proxy_headers=False))
    # One signal handler, both servers receive graceful shutdown.
    b.capture_signals=lambda: __import__('contextlib').nullcontext()
    task=asyncio.create_task(b.serve())
    try:await a.serve()
    finally:
        b.should_exit=True;await task
if __name__=='__main__':asyncio.run(serve())
