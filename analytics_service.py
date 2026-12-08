"""Tenant- and permission-aware analytics and document-topic graph generation."""
from __future__ import annotations
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import re
import os
import json
import database

STOPWORDS = set("about after again against also among because before being between both could does doing down during each few from further have having here into itself more most other over same some such than that their them then there these they this those through under until very what when where which while with would your document documents report reports page pages section sections company companies patient patients year years finance healthcare data information details table figure based according using shall may might must including related".split())
TOKEN_RE = re.compile(r"[a-z][a-z0-9-]{3,}", re.I)


def _date_of(value):
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        raw = str(value).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError:
            try: dt = datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError: return None
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_analytics(tenant_id: str, user_id: str, role: str, days: int = 30) -> dict:
    days = max(7, min(int(days), 90))
    docs = database.get_documents_for_user(user_id, tenant_id, role)
    is_admin = role in {"admin", "auditor"}
    with database.connection() as conn:
        query_sql = "SELECT latency_ms,created_at,domain,user_id,sources_cited FROM query_logs WHERE tenant_id=? ORDER BY id DESC LIMIT 5000"
        query_rows = conn.execute(query_sql, (tenant_id,)).fetchall()
        audit_sql = "SELECT action,created_at,user_id,resource_type FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 3000"
        audit_rows = conn.execute(audit_sql, (tenant_id,)).fetchall()
        ingestion_rows = conn.execute(
            "SELECT status,created_at,user_id,file_size_bytes,page_count,chunk_count FROM ingestion_events WHERE tenant_id=? ORDER BY id DESC LIMIT 5000",
            (tenant_id,)
        ).fetchall()
    if not is_admin:
        query_rows = [r for r in query_rows if str(r["user_id"] or "") == user_id]
        audit_rows = [r for r in audit_rows if str(r["user_id"] or "") == user_id]
        ingestion_rows = [r for r in ingestion_rows if str(r["user_id"] or "") == user_id]

    now = datetime.now(timezone.utc)
    start = now.date() - timedelta(days=days - 1)
    series = {}
    for offset in range(days):
        day = start + timedelta(days=offset)
        series[day.isoformat()] = {"date": day.isoformat(), "uploads": 0, "failed_uploads": 0, "queries": 0, "avg_latency_ms": 0}
    for doc in docs:
        dt = _date_of(doc.get("upload_timestamp"))
        if dt and dt.date().isoformat() in series:
            series[dt.date().isoformat()]["uploads"] += 1
    ingestion_status_counts = Counter()
    ingestion_failures_by_day = Counter()
    recent_ingestions = []
    for event in ingestion_rows:
        status = str(event["status"] or "unknown").lower()
        ingestion_status_counts[status] += 1
        event_dt = _date_of(event["created_at"])
        if event_dt and event_dt.date().isoformat() in series and status == "failed":
            ingestion_failures_by_day[event_dt.date().isoformat()] += 1
        if len(recent_ingestions) < 10:
            recent_ingestions.append({"status": status, "created_at": str(event["created_at"]),
                                      "file_size_bytes": max(0, int(event["file_size_bytes"] or 0)),
                                      "page_count": max(0, int(event["page_count"] or 0)),
                                      "chunk_count": max(0, int(event["chunk_count"] or 0))})
    for day, count in ingestion_failures_by_day.items():
        series[day]["failed_uploads"] = count
    latency_by_day = defaultdict(list)
    latencies = []
    domain_counts = Counter()
    citation_queries = 0
    source_documents_per_query = []
    cited_document_counts = Counter()
    visible_doc_names = {str(d["id"]): str(d.get("filename") or "Document") for d in docs}
    period_query_rows = []
    for row in query_rows:
        dt = _date_of(row["created_at"])
        if not dt or dt.date().isoformat() not in series:
            continue
        period_query_rows.append(row)
        day = dt.date().isoformat()
        series[day]["queries"] += 1
        latency = max(0.0, float(row["latency_ms"] or 0))
        latency_by_day[day].append(latency)
        latencies.append(latency)
        domain_counts[str(row["domain"] or "general").lower()] += 1
        try:
            source_payload = json.loads(database._dec(row["sources_cited"] or "[]"))
            source_ids = {str(item.get("document_id")) for item in source_payload
                          if isinstance(item, dict) and item.get("document_id")
                          and str(item.get("document_id")) in visible_doc_names}
        except Exception:
            source_ids = set()
        if source_ids:
            citation_queries += 1
            source_documents_per_query.append(len(source_ids))
            for source_id in source_ids:
                cited_document_counts[source_id] += 1
    for day, values in latency_by_day.items():
        series[day]["avg_latency_ms"] = round(sum(values) / len(values), 1) if values else 0
    uploads_by_domain = Counter(str(d.get("domain") or "general").lower() for d in docs)
    status_counts = Counter(str(d.get("status") or "unknown").lower() for d in docs)
    upload_bytes_by_domain = Counter()
    for d in docs:
        upload_bytes_by_domain[str(d.get("domain") or "general").lower()] += max(0, int(d.get("file_size_bytes") or 0))
    recent_audit_rows=[]
    for row in audit_rows:
        event_date=_date_of(row["created_at"])
        if event_date and event_date.date() >= start:
            recent_audit_rows.append(row)
    audit_counts = Counter(str(r["action"] or "other").split(".")[0] for r in recent_audit_rows)
    recent_events = []
    for row in recent_audit_rows[:12]:
        recent_events.append({"action": row["action"], "created_at": str(row["created_at"]),
                              "resource_type": row["resource_type"] or "system"})
    ordered = sorted(latencies)
    def percentile(p):
        if not ordered: return 0
        return round(ordered[min(len(ordered)-1, int((len(ordered)-1)*p))], 1)
    indexed_attempts = int(ingestion_status_counts.get("indexed", 0))
    failed_attempts = int(ingestion_status_counts.get("failed", 0))
    completed_attempts = indexed_attempts + failed_attempts
    return {
        "period_days": days,
        "kpis": {
            "documents": len(docs),
            "pages": sum(int(d.get("page_count") or 0) for d in docs),
            "chunks": sum(int(d.get("chunk_count") or 0) for d in docs),
            "queries": len(period_query_rows),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0,
            "p95_latency_ms": percentile(.95),
            "security_events": len(recent_audit_rows),
            "citation_coverage_pct": round((citation_queries / len(period_query_rows)) * 100, 1) if period_query_rows else 0,
            "avg_documents_per_answer": round(sum(source_documents_per_query) / len(source_documents_per_query), 2) if source_documents_per_query else 0,
            "answers_with_citations": citation_queries,
            "failed_uploads": failed_attempts,
            "duplicate_uploads": int(ingestion_status_counts.get("duplicate", 0)),
            "ingestion_success_pct": round((indexed_attempts / completed_attempts) * 100, 1) if completed_attempts else 0,
            "tracked_ingestion_attempts": sum(ingestion_status_counts.values()),
        },
        "daily": list(series.values()),
        "ingestion_by_status": [{"label": k.title(), "value": v} for k, v in ingestion_status_counts.most_common()],
        "recent_ingestions": recent_ingestions,
        "documents_by_domain": [{"label": k.title(), "value": v} for k,v in uploads_by_domain.most_common()],
        "documents_by_status": [{"label": k.replace("_", " ").title(), "value": v} for k,v in status_counts.most_common()],
        "storage_by_domain_mb": [{"label": k.title(), "value": round(v / (1024 * 1024), 2)} for k,v in upload_bytes_by_domain.most_common()],
        "queries_by_domain": [{"label": k.title(), "value": v} for k,v in domain_counts.most_common()],
        "top_cited_documents": [{"label": visible_doc_names[doc_id], "value": count}
                                for doc_id,count in cited_document_counts.most_common(8) if doc_id in visible_doc_names],
        "security_actions": [{"label": k.replace("_", " ").title(), "value": v} for k,v in audit_counts.most_common(8)],
        "recent_events": recent_events,
        "scope": "tenant" if is_admin else "personal",
    }


def build_knowledge_map(tenant_id: str, accessible_doc_ids: set[str], limit: int = 50) -> dict:
    """Build a document-topic map from indexed chunk terms, not fabricated entities."""
    if not accessible_doc_ids:
        return {"nodes": [], "edges": [], "kind": "document-topic-map", "note": "No accessible indexed documents."}
    try:
        from rag_engine import get_collection
        collection = get_collection()
        raw = collection.get(where={"$and": [{"tenant_id": tenant_id}, {"document_id": {"$in": sorted(accessible_doc_ids)}}]},
                            limit=max(1000, int(os.getenv("KNOWLEDGE_MAP_MAX_CHUNKS", "20000"))),
                            include=["documents", "metadatas"])
    except Exception:
        return {"nodes": [], "edges": [], "kind": "document-topic-map", "note": "The vector index is unavailable."}
    doc_terms = defaultdict(Counter)
    doc_meta = {}
    try:
        from privacy import redact_sensitive_text
    except Exception:
        redact_sensitive_text = lambda value: value
    for text, meta in zip(raw.get("documents") or [], raw.get("metadatas") or []):
        meta = meta or {}
        doc_id = str(meta.get("document_id") or "")
        if doc_id not in accessible_doc_ids:
            continue
        source = str(meta.get("source") or "Document")
        doc_meta[doc_id] = {"label": source, "domain": str(meta.get("domain") or "general")}
        safe_text = redact_sensitive_text(str(text or ""))
        terms = [t.lower() for t in TOKEN_RE.findall(safe_text) if t.lower() not in STOPWORDS and not t.isdigit()]
        doc_terms[doc_id].update(terms)
    ordered_docs = sorted(doc_meta, key=lambda d: sum(doc_terms[d].values()), reverse=True)[:max(1,min(limit,80))]
    visible = set(ordered_docs)
    nodes, edges = [], []
    topic_df = Counter()
    per_doc_topics = {}
    for doc_id in ordered_docs:
        top = [term for term,_ in doc_terms[doc_id].most_common(6)]
        per_doc_topics[doc_id] = top
        topic_df.update(set(top))
        nodes.append({"id": "doc:"+doc_id, "label": doc_meta[doc_id]["label"], "type": "document", "domain": doc_meta[doc_id]["domain"]})
    allowed_topics = {term for term, count in topic_df.most_common(35) if count >= 1}
    for term in sorted(allowed_topics):
        nodes.append({"id": "topic:"+term, "label": term, "type": "topic"})
    for doc_id, topics in per_doc_topics.items():
        for term in topics:
            if term in allowed_topics:
                edges.append({"source": "doc:"+doc_id, "target": "topic:"+term, "weight": int(doc_terms[doc_id][term])})
    return {"nodes": nodes, "edges": edges, "kind": "document-topic-map",
            "note": "Topics are extracted from indexed text using frequency-based keyword signals. They are navigational hints, not verified entities or causal relationships.",
            "documents_included": len(visible), "topics": len(allowed_topics),
            "max_documents_shown": max(1, min(limit, 80))}
