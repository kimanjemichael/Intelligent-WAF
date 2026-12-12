import json
import pytest,httpx
from fastapi.testclient import TestClient
from app.main import create_apps,Config
from app.engine import decide,Models
TOKEN='t'*40

def row(q='',path='/rest/products/search'):
    return {'method':'GET','url':'http://local'+path+('?q='+q if q else ''),'body':'','headers':[]}
@pytest.fixture
def stack(tmp_path):
    seen=[]
    def upstream(req):
        seen.append(req)
        if req.url.path=='/timeout':raise httpx.ReadTimeout('timed out')
        if req.url.path=='/fail':raise httpx.ConnectError('unavailable')
        return httpx.Response(200,stream=httpx.ByteStream(b'{"status":"success"}'),headers=[('content-type','application/json'),('set-cookie','a=1'),('set-cookie','b=2')])
    def build(mode='enforce',retention=10000):
        cfg=Config(upstream='http://backend:3000',mode=mode,token=TOKEN,db=str(tmp_path/(mode+str(retention)+'.db')),models=str(tmp_path/'models'),retention=retention)
        return (*create_apps(cfg,httpx.MockTransport(upstream)),seen)
    return build

def test_plain_name_and_context():
    assert decide(row('O%27Reilly'))['decision']=='ALLOW'
    r=decide(row('HTML+%3Cscript%3E+tag+tutorial'));assert r['decision']=='ALERT';assert r['context']=='product_search'
def test_boolean_and_path_block():
    assert decide(row("apple%27%29%29+OR+1%3D1--"))['decision']=='BLOCK'
    assert decide(row(path='/files/%2e%2e/secret'))['decision']=='BLOCK'
    assert decide(row('meaning+of+..%2F'))['decision']=='ALERT'
def test_encoded_ambiguity():assert decide(row('%2527'))['decision']=='ALERT'
def test_model_failure_and_disagreement():
    class M:
        error=None
        def predict(self,r):return {'a':.1,'b':.9}
    d=decide(row('apple'),M());assert d['models_disagree'];assert d['decision']=='ALERT';assert not d['ml_enforcement']
    class Broken:
        def predict(self,r):raise ValueError()
    assert decide(row('apple'),Broken())['model_status']=='degraded'
def test_forward_and_headers(stack):
    p,a,seen=stack()
    with TestClient(p) as c,TestClient(a) as admin:
        r=c.get('/rest/products/search?q=apple',headers={'X-WAF-Request-ID':'forged','X-Forwarded-For':'forged','Connection':'x-private','X-Private':'secret'})
        assert r.status_code==200 and len(r.headers.get_list('set-cookie'))==2
        req=seen[-1];assert req.headers['x-waf-request-id']!='forged';assert 'x-forwarded-for' not in req.headers;assert 'x-private' not in req.headers
        assert admin.get('/api/events').status_code==401
        e=admin.get('/api/events',headers={'Authorization':'Bearer '+TOKEN}).json()[0]
        assert e['effective_action']=='ALLOW';assert 'apple' not in json.dumps(e);assert 'body' not in e
        assert c.get('/api/events').status_code==200 # Proxy routes go to backend, not management API.
def test_enforce_block_never_forwards(stack):
    p,a,seen=stack()
    with TestClient(p) as c:
        assert c.get('/?q=apple%27%29%29%20OR%201%3D1--').status_code==403
        assert not seen
        assert c.get('/?q=HTML%20%3Cscript%3E%20tutorial').status_code==200

def test_shadow_forwards_and_reviews(stack):
    p,a,seen=stack('shadow')
    with TestClient(p) as c,TestClient(a) as admin:
        assert c.get('/?q=apple%27%29%29%20OR%201%3D1--').status_code==200
        h={'Authorization':'Bearer '+TOKEN};e=admin.get('/api/events',headers=h).json()[0]
        assert e['decision']=='BLOCK' and e['effective_action']=='ALERT'
        r=admin.post('/api/reviews',headers=h,json={'event_id':e['id'],'label':'benign'})
        assert r.json()['automatically_retrained'] is False
        assert len(admin.get('/api/reviews',headers=h).json())==1
        assert admin.post('/api/reviews',headers=h,json={'event_id':e['id'],'label':'oops'}).status_code==400

def test_limits_protocol_and_upstream_errors(stack):
    p,a,seen=stack()
    with TestClient(p) as c:
        assert c.post('/',content=b'x'*1048577).status_code==413
        assert c.post('/',content=b'x',headers={'Content-Encoding':'gzip'}).status_code==415
        assert c.request('TRACE','/').status_code==405
        assert c.get('/timeout').status_code==504
        assert c.get('/fail').status_code==502

def test_origin_is_fixed_and_body_preserved(stack):
    p,a,seen=stack()
    with TestClient(p) as c:
        c.post('/submit',content=b'a=hello%20world',headers={'Content-Type':'application/x-www-form-urlencoded'})
        assert seen[-1].content==b'a=hello%20world';assert seen[-1].url.host=='backend'

def test_retention(stack):
    p,a,seen=stack(retention=2)
    with TestClient(p) as c,TestClient(a) as admin:
        for _ in range(4):c.get('/apple')
        assert len(admin.get('/api/events',headers={'Authorization':'Bearer '+TOKEN}).json())==2

def test_config_rejects_weak_secret():
    with pytest.raises(ValueError):create_apps(Config(token='short'))
    with pytest.raises(ValueError):create_apps(Config(token=TOKEN,upstream='http://backend/path'))

def test_audit_failure_stops_forwarding(stack,monkeypatch):
    from app.store import Store
    p,a,seen=stack()
    with TestClient(p) as c:
        def broken(*args):raise OSError('disk full')
        monkeypatch.setattr(Store,'add',broken)
        assert c.get('/apple').status_code==503
        assert not seen

def test_cookie_isolation(stack):
    p,a,seen=stack()
    with TestClient(p) as c:
        c.get('/first')
        # Cookies emitted to a browser are still forwarded only when supplied by that visitor.
        c.cookies.clear();c.get('/second')
        assert 'cookie' not in seen[-1].headers

def test_model_artifact_checksums(tmp_path):
    (tmp_path/'manifest.json').write_text('{"version":"test","sha256":{}}')
    m=Models(tmp_path);assert m.error=='model_load_failed';assert not m.items


@pytest.mark.skipif(not __import__("pathlib").Path("models/manifest.json").exists(), reason="Trusted model bundle is not distributed in the source export")
def test_demo_models_are_loaded():
    m=Models('models');assert m.error is None
    d=decide(row('apple'),m)
    assert set(d['scores_uncalibrated'])=={'logistic_text','random_forest','hist_gradient_boosting'}
    assert not d['ml_enforcement']

def test_fixed_origin_with_untrusted_host(stack):
    p,a,seen=stack()
    with TestClient(p) as c:
        c.get('/ordinary',headers={'Host':'outside.example'})
        assert seen[-1].url.host=='backend'
