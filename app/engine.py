"""Versioned, deterministic policy. ML is advisory in release 0.1."""
import re, hashlib, json
from urllib.parse import unquote, unquote_plus, urlsplit
from pathlib import Path
from .waf_core import text, matrix
POLICY_VERSION='context-policy-0.1'
SQL=re.compile(r'''['"]\s*\)*\s*\b(?:or|and)\b\s+\d+\s*=\s*\d+''',re.I)
SCRIPT=re.compile(r'<\s*script\b',re.I)
TRAVERSAL=re.compile(r'\.\.[/\\]')

class Models:
    def __init__(self,directory):
        self.items={};self.error=None
        p=Path(directory); manifest=p/'manifest.json'
        if not manifest.exists(): return
        # Only locally trained, trusted joblib files: deserializing untrusted files executes code.
        import joblib
        try:
            m=json.loads(manifest.read_text()); self.version=m['version']
            for name in ('logistic_text','random_forest','hist_gradient_boosting'):
                f=p/(name+'.joblib')
                if hashlib.sha256(f.read_bytes()).hexdigest()!=m['sha256'][name]:
                    raise ValueError('Model checksum mismatch')
                self.items[name]=joblib.load(f)
        except Exception:
            self.items={};self.error='model_load_failed'
    def predict(self,row):
        return {name:float(model.predict_proba([text(row)] if name=='logistic_text' else matrix([row]))[0,1]) for name,model in self.items.items()}

def decide(row, models=None):
    u=urlsplit(row['url']); raw={'path':u.path,'query':u.query,'body':row.get('body','')}
    decoded={k:(unquote_plus(v) if k=='query' else unquote(v)) for k,v in raw.items()}
    reasons=[]; hard=False; context=(row['method']=='GET' and u.path=='/rest/products/search')
    for component,value in decoded.items():
        if SQL.search(value):
            reasons.append({'rule':'SQL_BOOLEAN_COMPARISON','component':component,'explanation':'Quote followed by a Boolean SQL comparison.'});hard=True
        if TRAVERSAL.search(value):
            reasons.append({'rule':'PARENT_DIRECTORY','component':component,'explanation':'Parent-directory marker in a file path.' if component=='path' else 'Parent-directory text needs context.'})
            hard |= component=='path'
        if SCRIPT.search(value):
            reasons.append({'rule':'SCRIPT_TAG','component':component,'explanation':'Script-like text in a search field; intent is uncertain.' if context and component=='query' else 'Script-like text requires review.'})
        if unquote(value)!=value:
            reasons.append({'rule':'MULTIPLE_ENCODING_VIEWS','component':component,'explanation':'Another decoding step changes the text; parser ambiguity requires review.'})
    scores={}; model_error=None
    if models:
        try: scores=models.predict(row);model_error=models.error
        except Exception: model_error='model_inference_failed'
    if model_error: reasons.append({'rule':'MODEL_UNAVAILABLE','component':'system','explanation':'Model service degraded; deterministic rules remain active.'})
    disagreement=bool(scores) and min(scores.values())<.5<=max(scores.values())
    if disagreement: reasons.append({'rule':'MODEL_DISAGREEMENT','component':'models','explanation':'Models disagree; no automatic model block is permitted.'})
    if scores and max(scores.values())>=.5 and not disagreement:
        reasons.append({'rule':'MODEL_ADVISORY','component':'models','explanation':'An unvalidated model score suggests review.'})
    decision='BLOCK' if hard else ('ALERT' if reasons else 'ALLOW')
    return {'decision':decision,'policy_version':POLICY_VERSION,'reasons':reasons,'scores_uncalibrated':scores,'models_disagree':disagreement,'ml_enforcement':False,'context':'product_search' if context else 'generic','model_status':'degraded' if model_error else ('demo_shadow' if scores else 'not_loaded')}
