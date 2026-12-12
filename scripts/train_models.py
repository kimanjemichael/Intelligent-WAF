"""Three model pipelines. Smoke mode deliberately emits no performance metrics."""
import argparse,json,time,platform,hashlib
from pathlib import Path
import joblib,numpy as np,sklearn
from sklearn.pipeline import make_pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier,HistGradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import confusion_matrix,precision_score,recall_score,f1_score,average_precision_score,roc_auc_score
from waf_core import read_rows,text,matrix,signature,FEATURE_NAMES

def fit_models(rows,out):
 y=np.array([r['label']=='malicious' for r in rows],dtype=int)
 if len(set(y))!=2:raise ValueError('Both classes required')
 models={
 'logistic_text':make_pipeline(TfidfVectorizer(analyzer='char',ngram_range=(3,5),max_features=20000,lowercase=False),LogisticRegression(C=1.0,class_weight='balanced',max_iter=1000,random_state=42)),
 'random_forest':RandomForestClassifier(n_estimators=150,max_depth=8,min_samples_leaf=2,class_weight='balanced',random_state=42,n_jobs=1),
 'hist_gradient_boosting':HistGradientBoostingClassifier(max_iter=100,max_leaf_nodes=15,min_samples_leaf=2,learning_rate=.08,l2_regularization=1,early_stopping=False,random_state=42)}
 stats={}
 for name,model in models.items():
  x=[text(r) for r in rows] if name=='logistic_text' else matrix(rows)
  t=time.perf_counter()
  if name=='hist_gradient_boosting':model.fit(x,y,sample_weight=compute_sample_weight('balanced',y))
  else:model.fit(x,y)
  joblib.dump(model,out/(name+'.joblib'))
  loaded=joblib.load(out/(name+'.joblib'));a=model.predict_proba(x)[:,1];b=loaded.predict_proba(x)[:,1]
  if not np.allclose(a,b):raise AssertionError('Reload prediction mismatch')
  stats[name]={'fit_seconds_environment_specific':time.perf_counter()-t,'reload_check':True,'parameters':{k:v for k,v in model.get_params().items() if isinstance(v,(str,int,float,bool,type(None)))}}
 return models,stats

def scores(model,name,rows):return model.predict_proba([text(r) for r in rows] if name=='logistic_text' else matrix(rows))[:,1]
def partition(rows,split):
 byid={r['request_id']:r for r in rows};parts={k:[byid[i] for i in split[k]] for k in ('train','validation','test')}
 ids=[i for k in parts for i in split[k]]
 if len(ids)!=len(set(ids)) or set(ids)!=set(byid):raise ValueError('Split must cover each row exactly once')
 for a,b in [('train','validation'),('train','test'),('validation','test')]:
  for key in [lambda r:r['group_id'],signature]:
   if {key(r) for r in parts[a]} & {key(r) for r in parts[b]}:raise ValueError('Group or signature leakage')
 for name,part in parts.items():
  for lab in ('benign','malicious'):
   if sum(r['label']==lab for r in part)<20:raise ValueError(f'{name}: need at least 20 rows per class for research mode; this is a minimum implementation gate, not statistical sufficiency')
 return parts

def main():
 a=argparse.ArgumentParser();a.add_argument('--data',required=True,type=Path);a.add_argument('--out',required=True,type=Path);a.add_argument('--mode',choices=['smoke','research'],default='smoke');a.add_argument('--split',type=Path);args=a.parse_args()
 rows=read_rows(args.data)
 if any(r.get('collection_role')=='targeted_challenge' for r in rows):raise ValueError('Challenge rows must stay separate')
 parts=None
 if args.mode=='research':
  if not args.split:raise ValueError('Research mode requires a reviewed split JSON')
  parts=partition(rows,json.loads(args.split.read_text()))
 args.out.mkdir(parents=True,exist_ok=False)
 models,stats=fit_models(parts['train'] if parts else rows,args.out)
 report={'mode':args.mode,'data_sha256':hashlib.sha256(args.data.read_bytes()).hexdigest(),'rows':len(rows),'malicious':sum(r['label']=='malicious' for r in rows),'versions':{'python':platform.python_version(),'sklearn':sklearn.__version__,'numpy':np.__version__},'structured_numeric_features':FEATURE_NAMES,'models':stats,'performance_claims_permitted':False}
 predictions=[]
 for name,model in models.items():
  if not parts:
   for r,s in zip(rows,scores(model,name,rows)):predictions.append({'request_id':r['request_id'],'model':name,'score_uncalibrated':float(s),'prediction_role':'in_sample_smoke_only'})
  else:
   val=parts['validation'];yv=np.array([r['label']=='malicious' for r in val]);sv=scores(model,name,val)
   choices=[]
   for t in np.r_[np.unique(sv),np.nextafter(max(sv),np.inf)]:
    pred=sv>=t;fpr=float(pred[~yv].mean());rec=float(pred[yv].mean())
    if fpr<=.08:choices.append((rec,-fpr,float(t)))
   _,_,threshold=max(choices)
   test=parts['test'];yt=np.array([r['label']=='malicious' for r in test]);st=scores(model,name,test);pt=st>=threshold
   tn,fp,fn,tp=confusion_matrix(yt,pt,labels=[False,True]).ravel()
   report['models'][name]['held_out']={'threshold_selected_on_validation':threshold,'tp':int(tp),'fp':int(fp),'tn':int(tn),'fn':int(fn),'recall':recall_score(yt,pt,zero_division=0),'precision':precision_score(yt,pt,zero_division=0),'f1':f1_score(yt,pt,zero_division=0),'fpr':float(fp/(fp+tn)),'average_precision':average_precision_score(yt,st),'roc_auc':roc_auc_score(yt,st),'warning':'No independent review of supplied split or confidence intervals; do not equate minimum count gates with sufficient evidence'}
   for r,s in zip(test,st):predictions.append({'request_id':r['request_id'],'model':name,'score_uncalibrated':float(s),'prediction_role':'held_out_test'})
 (args.out/'run_report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 (args.out/'predictions.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in predictions),encoding='utf-8')
 print(json.dumps({'mode':args.mode,'rows':len(rows),'models':list(models),'reload_checks':'passed','independent_performance_claims':False}))
if __name__=='__main__':main()
