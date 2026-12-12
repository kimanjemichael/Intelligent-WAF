"""Rebuild demo models from supplied reviewed development rows; no quality claims."""
from pathlib import Path
import sys,json,hashlib
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'app'))
from train_models import fit_models
from waf_core import read_rows
p=root/'models';p.mkdir(exist_ok=True)
models,stats=fit_models(read_rows(root/'data/development.jsonl'),p)
manifest={'version':'v6-demo-only','quality':'smoke_only','ml_enforcement':False,'sha256':{n:hashlib.sha256((p/(n+'.joblib')).read_bytes()).hexdigest() for n in models}}
(p/'manifest.json').write_text(json.dumps(manifest,indent=2))
print('Demo models rebuilt. No independent evaluation or automatic ML blocking.')
