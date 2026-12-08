"""Run offline integration on synthetic PDFs; no pretrained model or external LLM required.
Uses actual Flask routes, SQLite, PyMuPDF, Tesseract, Chroma with deterministic hashed
token embeddings, actual BM25 and local generation fixture. Not a production-model benchmark.
Run from project root: python validation/offline_integration.py --output <dir> [--browser].
"""
import argparse, hashlib, io, json, math, os, pathlib, re, secrets, statistics, sys, time, tempfile
from types import SimpleNamespace
from collections import Counter
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);parser.add_argument('--browser',action='store_true');parser.add_argument('--browser-executable',default=None);args=parser.parse_args()
output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=True)
runtime=Path(tempfile.mkdtemp(prefix='runtime-',dir=output))
os.environ.update(APP_ENV='development',DATABASE_PATH=str(runtime/'test.db'),UPLOAD_DIR=str(runtime/'uploads'),CHROMA_DATA_PATH=str(runtime/'chroma'),ENABLE_RERANKER='false',ENABLE_OCR='true',REQUIRE_MFA='false',GROQ_API_KEY='',LLM_DATA_PROCESSING_APPROVED='false',SECRET_KEY=secrets.token_hex(32),PRESIDIO_DLP_ENABLED='false',COOKIE_SECURE='false',TRUST_PROXY='false',ENABLE_CLAMAV='false',REQUIRE_MALWARE_SCAN='false',DATABASE_URL='',REDIS_URL='',OIDC_ENABLED='false')
import fitz
from PIL import Image,ImageDraw,ImageFont
from chromadb import PersistentClient
import numpy as np
import rag_engine
import database
from flask import Flask
from app import app
from evaluate_dataset import resolve_scope,evaluate_records
from ingestion import extract_pdf_pages
from evaluation import evaluate_retrieval
class HashEmbedding:
    @staticmethod
    def name():return "offline-hashed-tokens-v1"
    def get_config(self):return {}
    @staticmethod
    def build_from_config(config):return HashEmbedding()
    def __call__(self,input):
        result=[]
        for text in input:
            v=np.zeros(384,dtype=np.float32)
            for tok in re.findall(r'[a-z0-9]+',text.lower()):
                h=int.from_bytes(hashlib.sha256(tok.encode()).digest()[:8],'big')
                v[h%384]+=1
            norm=np.linalg.norm(v)
            if norm:v/=norm
            else:v[0]=1
            result.append(v.tolist())
        return result
    def embed_query(self,input):return self(input)
    def embed_documents(self,input):return self(input)
rag_engine._chroma_client=PersistentClient(path=str(runtime/'chroma'))
rag_engine._collection=rag_engine._chroma_client.get_or_create_collection('synthetic_benchmark',embedding_function=HashEmbedding(),metadata={'hnsw:space':'cosine'})
rag_engine._reranker_checked=True;rag_engine._reranker=None
class FixtureCompletions:
    def create(self,**kw):
        prompt=kw['messages'][-1]['content']
        blocks=re.findall(r'\[(C\d+)\] \[Document:.*?\]\n(.*?)\n<<<UNTRUSTED_DOCUMENT_EVIDENCE_END>>>',prompt,re.S)
        if not blocks:raise ValueError('No retrieved evidence in fixture')
        cid,passage=blocks[0];answer=f"Offline verification fixture (not an LLM): {passage.splitlines()[0][:180]} [{cid}]"
        if kw.get('stream'):
            return iter([SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=s))]) for s in (answer[:len(answer)//2],answer[len(answer)//2:])])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=answer))])
rag_engine.get_llm_client=lambda:SimpleNamespace(chat=SimpleNamespace(completions=FixtureCompletions()))
password="Bench-Only-"+secrets.token_hex(8)+"aA1!"
owner=database.create_user('test-owner@example.invalid',password,'admin','bench-tenant')
outsider=database.create_user('test-outsider@example.invalid',password,'admin','other-tenant')
auditor=database.create_user('test-auditor@example.invalid',password,'auditor','bench-tenant')
checks=[]
def check(name,condition,details=None):
    checks.append({'name':name,'passed':bool(condition),'details':details})
    if not condition:raise AssertionError(name+': '+str(details))
def login(email):
    c=app.test_client();csrf=c.get('/api/auth/me').json['csrf_token']
    out=c.post('/api/auth/login',json={'email':email,'password':password},headers={'X-CSRF-Token':csrf})
    assert out.status_code==200,out.get_data(as_text=True)
    return c,{'X-CSRF-Token':out.json['csrf_token']}
c,h=login(owner['email']);other,oh=login(outsider['email']);audit,ah=login(auditor['email'])
check('Unauthenticated document list denied',app.test_client().get('/api/documents').status_code==401)
check('Login with real password hash and session',c.get('/api/auth/me').json['authenticated'])
check('Mutation without CSRF denied',c.post('/api/query',json={'query':'test'}).status_code==400)
def create_pdf(name,n,facts):
    p=output/name;doc=fitz.open()
    for i in range(1,n+1):
        pg=doc.new_page();fact=facts.get(i,f'Synthetic administrative record {name} page {i}. Routine general operational notes. No specific contract terms recorded.')
        pg.insert_text((55,85),fact,fontsize=12)
    doc.save(p);doc.close();return p
facts={
 'supplier-contract.pdf':(10,{3:'Orchid equipment warranty is thirty months. Service renewal requires written notice.',9:'Supplier dispute venue is Jaipur arbitration centre.'}),
 'finance-policy.pdf':(50,{21:'Cobalt quarterly allowance is 420 units. Finance reconciliation is scheduled monthly.',44:'Ledger approval requires two finance reviewers. Service renewal requires budget review.'}),
 'operations-manual.pdf':(100,{37:'Saffron instrument calibration interval is ninety days.',88:'Emerald incident escalation threshold is four hours.'}),
}
uploaded={}
def upload(p,access='Tenant',client=c,header=h):
    start=time.perf_counter();resp=client.post('/api/upload',data={'file':(io.BytesIO(p.read_bytes()),p.name),'access_level':access,'domain':'general','version':'synthetic-1'},headers=header,content_type='multipart/form-data')
    elapsed=(time.perf_counter()-start)*1000
    return resp,round(elapsed,2)
for name,(n,marked) in facts.items():
    p=create_pdf(name,n,marked);rsp,ms=upload(p)
    check(f'Upload {n}-page native PDF',rsp.status_code==201 and rsp.json['pages_total']==n and rsp.json['chunks_added']==n,rsp.get_data(as_text=True)[:280])
    uploaded[name]={**rsp.json,'wall_ms':ms}
# Synthetic scanned page from a rendered image; independently known text.
scan_text='SCANNED POLICY\nIndigo archive retention period is seven years.\nRecords must be reviewed annually.'
im=Image.new('RGB',(1600,650),'white');draw=ImageDraw.Draw(im);font=ImageFont.truetype('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',50)
draw.multiline_text((80,100),scan_text,font=font,fill='black',spacing=25)
png=output/'scanned.png';im.save(png)
scan=output/'scanned-policy.pdf';doc=fitz.open();pg=doc.new_page(width=800,height=325);pg.insert_image(pg.rect,filename=str(png));doc.save(scan);doc.close()
r,ms=upload(scan);check('Scanned PDF upload and OCR',r.status_code==201 and r.json['pages_extracted']==1,r.get_data(as_text=True)[:300]);uploaded[scan.name]={**r.json,'wall_ms':ms}
ocr=extract_pdf_pages(scan)[0];tokens=lambda s:re.findall(r'[a-z0-9]+',s.lower())
truth=tokens(scan_text);actual=tokens(ocr['text']);matches=sum((Counter(truth)&Counter(actual)).values())
check('Scanned page used Tesseract OCR',ocr['extraction_method']=='tesseract_ocr')
# Private record for negative access tests.
priv=create_pdf('private-policy.pdf',1,{1:'Private confidential synthetic test marker alpha.'});r,_=upload(priv,'Private');check('Private record uploaded',r.status_code==201);private_id=r.json['document_id']
dup,_=upload(output/'supplier-contract.pdf');check('Duplicate rejected without reindexing',dup.status_code==200 and dup.json['status']=='already_indexed')
bad=output/'invalid.pdf';bad.write_bytes(b'not a PDF');r,_=upload(bad);check('Invalid PDF signature rejected',r.status_code==400)
r,_=upload(output/'supplier-contract.pdf',client=audit,header=ah);check('Read-only auditor cannot upload',r.status_code==403)
check('Other tenant document list is empty',not other.get('/api/documents').json.get('documents',[]))
scope=[v['document_id'] for v in uploaded.values()]
check('Scope resolver uses authorised corpus',resolve_scope(owner['email'],scope)==scope)
try:resolve_scope(outsider['email'],scope);ok=False
except ValueError:ok=True
check('Evaluation refuses cross-tenant corpus',ok)
check('Retrieval fails closed without corpus',rag_engine.retrieve_chunks('Orchid',allowed_doc_ids=[])==[])
queries=[
 ('Orchid equipment warranty', [('supplier-contract.pdf',3)]),
 ('Supplier dispute Jaipur arbitration', [('supplier-contract.pdf',9)]),
 ('Cobalt quarterly allowance', [('finance-policy.pdf',21)]),
 ('Ledger approval finance reviewers', [('finance-policy.pdf',44)]),
 ('Saffron instrument calibration interval', [('operations-manual.pdf',37)]),
 ('Emerald incident escalation threshold', [('operations-manual.pdf',88)]),
 ('Indigo archive retention years', [('scanned-policy.pdf',1)]),
 ('Service renewal requirements', [('supplier-contract.pdf',3),('finance-policy.pdf',44)]),
]
records=[{'query':query,'domain':'general','relevant_chunk_ids':[uploaded[name]['document_id']+f'_p{page}_c0' for name,page in targets]} for query,targets in queries]
(output/'labelled_queries.json').write_text(json.dumps(records,indent=2))
metrics=evaluate_records(records,scope,5)
latencies=[];citation_total=0;citation_valid=0;hits=[];cross_docs=[]
for rep in range(3):
 for rec in records:
    start=time.perf_counter();result=rag_engine.prepare_query(rec['query'],top_k=5,domain='general',allowed_doc_ids=scope)
    latencies.append((time.perf_counter()-start)*1000)
    ids=[z['chunk_id'] for z in result['sources']]
    hits.append(bool(set(ids[:5])&set(rec['relevant_chunk_ids'])))
    if rep==0 and rec is records[-1]:cross_docs=result['documents_considered']
    for item in result['sources']:
        citation_total+=1; inspected=c.get('/api/source-chunk',query_string={'chunk_id':item['chunk_id']})
        if inspected.status_code==200 and inspected.json['document_id']==item['document_id'] and inspected.json['page']==item['page'] and item['text'] in inspected.json['excerpt']:citation_valid+=1
# API integration on the same actual Flask app. Mock generation output is labelled.
r=c.post('/api/query',json={'query':'Orchid equipment warranty','top_k':5,'stream':False,'selected_doc_ids':scope},headers=h)
check('Nonstream query with fixture response',r.status_code==200 and 'Offline verification fixture' in r.json.get('answer',''),r.get_data(as_text=True)[:300]);nonstream=r.json
r=c.post('/api/query',json={'query':'Service renewal requirements','top_k':5,'stream':True,'selected_doc_ids':scope},headers=h)
stream=[json.loads(x[6:]) for x in r.get_data(as_text=True).splitlines() if x.startswith('data: ')]
check('Streaming query completes and stores interaction',r.status_code==200 and stream[-1].get('done') and 'error' not in stream[-1],stream[-1]);stream_done=stream[-1]
check('Cross-tenant selected document denied',other.post('/api/query',json={'query':'Orchid','selected_doc_ids':scope,'stream':False},headers=oh).status_code==404)
check('Cross-tenant source citation denied',other.get('/api/source-chunk',query_string={'chunk_id':records[0]['relevant_chunk_ids'][0]}).status_code==404)
check('Private citation denied to same-tenant auditor',audit.get('/api/source-chunk',query_string={'chunk_id':private_id+'_p1_c0'}).status_code==404)
check('Citation provenance matches inspected page',citation_valid==citation_total,{'valid':citation_valid,'total':citation_total})
check('Cross-document retrieval returns both relevant source documents',all(x in cross_docs for x in ('supplier-contract.pdf','finance-policy.pdf')),cross_docs)
analytics=c.get('/api/analytics/overview');check('Analytics endpoint returns data',analytics.status_code==200)
results={'configuration':{'python':sys.version.split()[0],'pymupdf':fitz.VersionBind,'chromadb':__import__('chromadb').__version__,'flask':__import__('importlib.metadata',fromlist=['version']).version('flask'),'embedding':'deterministic hashed-token 384-dimensional vectors, NOT Sentence Transformers','reranker':'disabled','generation':'local controlled response fixture, NOT a language model','data':'synthetic documents only','ocr':'Tesseract installed'},'checks':checks,'upload':[{'name':name,**{k:v for k,v in obj.items() if k in ('pages_total','chunks_added','wall_ms','timings_ms')}} for name,obj in uploaded.items()],'ocr':{'method':ocr['extraction_method'],'expected_words':len(truth),'matched_words':matches,'extracted_words':len(actual),'text':ocr['text']},'retrieval':metrics,'retrieval_repeat':{'queries':len(latencies),'median_ms':round(statistics.median(latencies),2),'mean_ms':round(statistics.mean(latencies),2),'p95_ms':round(sorted(latencies)[math.ceil(.95*len(latencies))-1],2),'hit_rate_at_5':sum(hits)/len(hits)},'citations':{'valid':citation_valid,'total':citation_total},'cross_docs':cross_docs,'query_fixture':{'nonstream_ms':nonstream['latency_ms'],'nonstream_stages':nonstream['timings_ms'],'stream_ms':stream_done['latency_ms'],'stream_stages':stream_done['timings_ms']}}
(output/'technical_results.json').write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2),flush=True)
if args.browser:
    from werkzeug.serving import make_server
    import threading
    from playwright.sync_api import sync_playwright
    server=make_server('127.0.0.1',0,app,threaded=True);threading.Thread(target=server.serve_forever,daemon=True).start()
    url=f'http://127.0.0.1:{server.server_port}'
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=args.browser_executable,headless=True,args=['--no-sandbox','--disable-gpu','--no-zygote','--single-process'])
        page=browser.new_page(viewport={'width':1440,'height':900},device_scale_factor=1)
        page.goto(url+'/login',wait_until='domcontentloaded');page.wait_for_timeout(1000);page.screenshot(path=str(output/'live-login.png'))
        page.fill('#email',owner['email']);page.fill('#password',password);page.locator('#loginForm button[type=submit]').click();page.wait_for_url(url+'/',timeout=20000,wait_until='domcontentloaded')
        page.wait_for_timeout(1300);page.screenshot(path=str(output/'live-workspace.png'))
        page.locator('[data-view=library]').click();page.wait_for_timeout(600)
        proof=create_pdf('browser-proof.pdf',1,{1:'Browser upload validation marker: copper checklist completed.'})
        with page.expect_response(lambda r:'/api/upload/batch' in r.url and r.request.method=='POST',timeout=20000) as upload_response:
            page.locator('#fileInput').set_input_files(str(proof))
        response=upload_response.value;assert response.status==200 and response.json()['uploaded_count']==1,response.text()
        page.locator('#documentGrid').get_by_text('browser-proof.pdf',exact=False).first.wait_for(timeout=15000)
        page.wait_for_timeout(600);page.screenshot(path=str(output/'live-library.png'))
        page.locator('[data-view=chat]').click();page.locator('#newChatBtn').click();page.wait_for_timeout(1000)
        page.fill('#queryInput','Orchid equipment warranty')
        with page.expect_response(lambda r:'/api/query' in r.url and r.request.method=='POST',timeout=20000):
            page.locator('#sendBtn').click()
        page.get_by_text('Offline verification fixture (not an LLM)',exact=False).last.wait_for(timeout=20000)
        page.locator('.source-chip').first.wait_for(timeout=20000)
        page.wait_for_timeout(600);page.screenshot(path=str(output/'live-query.png'))
        page.locator('.source-chip').first.click()
        page.locator('#inspectorContent').get_by_text('Highlighted supporting passage').wait_for(timeout=15000)
        page.wait_for_timeout(600);page.screenshot(path=str(output/'live-citation.png'))
        page.locator('#closeInspectorBtn').click();page.wait_for_timeout(400)
        page.locator('[data-view=analytics]').click();page.wait_for_timeout(1300);page.screenshot(path=str(output/'live-analytics.png'))
        page.locator('[data-view=settings]').click();page.wait_for_timeout(1000);page.screenshot(path=str(output/'live-settings.png'))
        browser.close()
    server.shutdown()
    results['browser']={'status':'passed','browser_upload':'one extra synthetic one-page PDF uploaded through the live web UI after benchmark','captures':['live-login.png','live-workspace.png','live-query.png','live-citation.png','live-library.png','live-analytics.png','live-settings.png']}
    (output/'technical_results.json').write_text(json.dumps(results,indent=2))
