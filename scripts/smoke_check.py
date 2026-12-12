"""Only benign traffic, fixed loopback lab target."""
import urllib.request,json
url='http://127.0.0.1:18082/rest/products/search?q=apple'
with urllib.request.urlopen(url,timeout=20) as r:
    data=json.load(r)
    print('HTTP:',r.status,'WAF request ID:',r.headers.get('X-WAF-Request-ID'))
    print('Response status:',data.get('status'),'Products:',len(data.get('data',[])))
