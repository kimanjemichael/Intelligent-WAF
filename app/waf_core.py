"""Request representations and transparent teaching rules. No network calls."""
import json,re,hashlib
from urllib.parse import urlsplit,unquote,parse_qsl,urlencode
import numpy as np
FEATURE_NAMES=['path_length','query_length','body_length','body_text_available','header_count','raw_percent_count','decoded_text_length','decoded_single_quote_count','decoded_double_quote_count','decoded_angle_bracket_count','decoded_semicolon_count','decoded_parenthesis_count','decoded_parent_directory_count','decoded_control_character_count']
RULES={'SQL_BOOLEAN_COMPARISON':re.compile(r"['\"]\s*\)*\s*\b(?:or|and)\b\s+\d+\s*=\s*\d+",re.I),'SCRIPT_TAG':re.compile(r'<\s*script\b',re.I),'PARENT_DIRECTORY':re.compile(r'\.\.[/\\]')}
def components(r):
 u=urlsplit(r['url']); return {'path':u.path,'query':u.query,'body':r.get('body') or ''}
def text(r):
 c=components(r);return r['method']+'\n'+'\n'.join(c.values())+'\nDECODED\n'+'\n'.join(unquote(v,errors='replace') for v in c.values())
def features(r):
 c=components(r);raw='\n'.join(c.values());d=unquote(raw,errors='replace')
 return dict(zip(FEATURE_NAMES,[len(c['path']),len(c['query']),len(c['body']),int(r.get('body_text_available',False)),len(r.get('headers',[])),raw.count('%'),len(d),d.count("'"),d.count('"'),d.count('<')+d.count('>'),d.count(';'),d.count('(')+d.count(')'),d.count('../')+d.count('..\\'),sum(ord(x)<32 and x not in '\n\r\t' for x in d)]))
def matrix(rows):return np.asarray([[features(r)[k] for k in FEATURE_NAMES] for r in rows],dtype=float)
def rule_matches(r):return [{'rule_id':k,'component':c} for c,t in components(r).items() for k,v in RULES.items() if v.search(unquote(t,errors='replace'))]
def signature(r):
 c=components(r);q=[(k,v) for k,v in parse_qsl(c['query'],keep_blank_values=True) if k not in ('t','sid')]
 return hashlib.sha256(json.dumps([r['method'],c['path'],sorted(q),c['body']],sort_keys=True).encode()).hexdigest()
def read_rows(path):
 with open(path,encoding='utf-8-sig') as f:rows=[json.loads(x) for x in f if x.strip()]
 if len({r['request_id'] for r in rows})!=len(rows):raise ValueError('Duplicate request IDs')
 if any(r['label'] not in ('benign','malicious') for r in rows):raise ValueError('Invalid label')
 return rows
