"""Evaluate retrieval on an explicitly authorised, labelled corpus.

Local operator tool: pass an active evaluation account and explicit document IDs.
No document IDs are inferred from dataset labels. The server's fail-closed scope
is retained; use only a dedicated synthetic or public evaluation corpus.
"""
from __future__ import annotations
import argparse
import json
import statistics
import time
from pathlib import Path
import database
from evaluation import evaluate_retrieval
from rag_engine import retrieve_chunks

def resolve_scope(email: str, document_ids: list[str]) -> list[str]:
    user=database.get_user_by_email(email)
    if not user or not user.get("is_active"):
        raise ValueError("An active evaluation account is required.")
    scoped=list(dict.fromkeys(document_ids))
    access=set(database.get_accessible_document_ids(user["id"],user["tenant_id"],user["role"]))
    if not scoped or not set(scoped).issubset(access):
        raise ValueError("Specify an explicit corpus accessible to the evaluation account.")
    return scoped

def evaluate_records(records: list[dict], scope: list[str], k: int) -> dict:
    if not isinstance(records,list) or not records:raise ValueError("A non-empty JSON array is required.")
    if not scope or k<1:raise ValueError("An explicit nonempty corpus and positive k are required.")
    per_query=[];timings=[]
    for record in records:
        query=record.get("query","").strip();relevant=set(record.get("relevant_chunk_ids",[]))
        if not query or not relevant:raise ValueError("Each record needs a query and relevant_chunk_ids.")
        if not all(isinstance(cid,str) and any(cid.startswith(doc+"_p") for doc in scope) for cid in relevant):
            raise ValueError("A relevance label is outside the authorised evaluation corpus.")
        start=time.perf_counter()
        hits=retrieve_chunks(query,top_k=k,domain=record.get("domain","general"),allowed_doc_ids=scope)
        timings.append((time.perf_counter()-start)*1000)
        per_query.append(evaluate_retrieval([item["id"] for item in hits],relevant,k))
    metrics={key:round(statistics.mean(row[key] for row in per_query),4) for key in per_query[0]}
    return {"queries_evaluated":len(per_query),"k":k,"mean_metrics":metrics,
            "retrieval_ms":{"mean":round(statistics.mean(timings),2),"median":round(statistics.median(timings),2)}}

def main() -> None:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset");parser.add_argument("--k",type=int,default=5)
    parser.add_argument("--user-email",required=True,help="Active account authorised for the dedicated evaluation corpus")
    parser.add_argument("--document-id",action="append",required=True,help="Authorised corpus document ID; repeat for each document")
    args=parser.parse_args()
    try:
        scope=resolve_scope(args.user_email,args.document_id)
        result=evaluate_records(json.loads(Path(args.dataset).read_text(encoding="utf-8")),scope,args.k)
    except (ValueError,OSError) as exc:raise SystemExit(str(exc)) from exc
    print(json.dumps(result,indent=2))

if __name__=="__main__":main()
