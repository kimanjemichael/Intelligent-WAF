"""Exercise the shipped two-port entry point in a real subprocess."""
import os,sys,subprocess,time
import httpx

def test_shipped_entry_point(tmp_path):
    env=os.environ.copy();env.update(WAF_ADMIN_TOKEN='q'*40,WAF_DB=str(tmp_path/'events.db'),WAF_UPSTREAM='http://127.0.0.1:39999',WAF_MODE='shadow',OMP_NUM_THREADS='1',OPENBLAS_NUM_THREADS='1')
    p=subprocess.Popen([sys.executable,'-m','app.main'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        with httpx.Client(trust_env=False,timeout=2) as c:
            ready=False
            for _ in range(200):
                if p.poll() is not None:break
                try:
                    if c.get('http://127.0.0.1:9000/healthz').status_code==200:ready=True;break
                except httpx.HTTPError:pass
                time.sleep(.1)
            assert ready,'Two-port application did not become ready'
            h={'Authorization':'Bearer '+'q'*40}
            status=c.get('http://127.0.0.1:9000/api/status',headers=h).json()
            assert status['model_status']=='demo_shadow'
            assert c.get('http://127.0.0.1:9000/').status_code==200
            assert c.get('http://127.0.0.1:8080/rest/products/search?q=apple').status_code==502
            events=c.get('http://127.0.0.1:9000/api/events',headers=h).json()
            assert events[0]['status']==502
    finally:
        p.terminate()
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.kill();p.wait()
