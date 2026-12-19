-- Tighten knowledge write ACL for private collections and preserve project scope in retrieval provenance.
CREATE OR REPLACE FUNCTION knowledge.can_write_collection(p_collection_id uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE c record; actor uuid;
BEGIN
 actor:=gneuro_private.api_current_principal_id();
 IF actor IS NULL THEN RETURN false; END IF;
 SELECT * INTO c FROM knowledge.collections x WHERE x.tenant_id=gneuro_private.api_current_tenant_id()
  AND x.id=p_collection_id AND x.status='active';
 IF NOT FOUND THEN RETURN false; END IF;
 IF c.created_by_principal_id=actor OR gneuro_private.api_has_tenant_role('admin')
  OR gneuro_private.api_has_tenant_role('owner') THEN RETURN true; END IF;
 IF c.visibility='private' THEN RETURN false; END IF;
 IF c.visibility='tenant' THEN RETURN identity.has_capability('knowledge:write',NULL); END IF;
 IF c.visibility='project' THEN
  RETURN gneuro_private.api_can_access_project(c.project_id,'admin')
   OR identity.has_capability('knowledge:write',c.project_id);
 END IF;
 RETURN false;
END;
$fn$;

CREATE OR REPLACE FUNCTION knowledge.search_chunks(
 p_query text,p_collection_id uuid DEFAULT NULL,p_project_id uuid DEFAULT NULL,p_limit integer DEFAULT 10
)
RETURNS TABLE(retrieval_run_id uuid,document_id uuid,document_version_id uuid,chunk_id uuid,chunk_index integer,
 title text,source_uri text,content text,score real,citation jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE tenant uuid; actor uuid; run_id uuid; n integer; qhash text; hits jsonb; scoped_project uuid;
BEGIN
 tenant:=gneuro_private.api_current_tenant_id(); actor:=gneuro_private.api_current_principal_id();
 IF tenant IS NULL OR actor IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
 IF NOT (gneuro_private.api_has_scope('knowledge:read') OR gneuro_private.api_has_tenant_role('viewer')
  OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner')
  OR (p_project_id IS NOT NULL AND gneuro_private.api_can_access_project(p_project_id,'viewer'))
  OR (p_collection_id IS NOT NULL AND EXISTS(SELECT 1 FROM knowledge.collections c
    WHERE c.tenant_id=tenant AND c.id=p_collection_id AND c.project_id IS NOT NULL
      AND gneuro_private.api_can_access_project(c.project_id,'viewer')))) THEN
  RAISE EXCEPTION 'missing knowledge:read permission' USING ERRCODE='42501';
 END IF;
 IF p_query IS NULL OR length(trim(p_query)) NOT BETWEEN 1 AND 512 OR p_limit NOT BETWEEN 1 AND 50 THEN
  RAISE EXCEPTION 'invalid search request' USING ERRCODE='22023';
 END IF;
 IF p_collection_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM knowledge.collections c WHERE c.tenant_id=tenant AND c.id=p_collection_id)
  THEN RAISE EXCEPTION 'collection not found' USING ERRCODE='P0002'; END IF;
 IF p_collection_id IS NOT NULL AND p_project_id IS NOT NULL AND NOT EXISTS(
  SELECT 1 FROM knowledge.collections c WHERE c.tenant_id=tenant AND c.id=p_collection_id AND c.project_id=p_project_id
 ) THEN RAISE EXCEPTION 'collection/project scope mismatch' USING ERRCODE='22023'; END IF;
 IF p_project_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM core.projects p WHERE p.tenant_id=tenant AND p.id=p_project_id)
  THEN RAISE EXCEPTION 'project not found' USING ERRCODE='P0002'; END IF;
 scoped_project:=p_project_id;
 IF scoped_project IS NULL AND p_collection_id IS NOT NULL THEN
  SELECT c.project_id INTO scoped_project FROM knowledge.collections c WHERE c.tenant_id=tenant AND c.id=p_collection_id;
 END IF;
 qhash:=encode(extensions.digest(convert_to(trim(p_query),'UTF8'),'sha256'),'hex');
 WITH matches AS (
  SELECT c.id chunk_id,c.document_id,c.document_version_id,c.chunk_index,
   ts_rank(c.search_vector,q.query) score
  FROM knowledge.document_chunks c
  JOIN knowledge.documents d ON d.tenant_id=c.tenant_id AND d.id=c.document_id
  JOIN knowledge.sources s ON s.tenant_id=d.tenant_id AND s.id=d.source_id
  CROSS JOIN LATERAL (SELECT CASE c.language
   WHEN 'ru' THEN websearch_to_tsquery('russian'::regconfig,trim(p_query))
   WHEN 'en' THEN websearch_to_tsquery('english'::regconfig,trim(p_query))
   ELSE websearch_to_tsquery('simple'::regconfig,trim(p_query)) END query) q
  WHERE c.tenant_id=tenant AND d.status='active' AND s.status='active'
   AND d.current_version_id=c.document_version_id
   AND (p_collection_id IS NULL OR d.collection_id=p_collection_id)
   AND (p_project_id IS NULL OR d.project_id=p_project_id)
   AND knowledge.can_read_document(d.id) AND c.search_vector @@ q.query
 ), ranked AS (
  SELECT m.*,row_number() OVER(ORDER BY m.score DESC,m.chunk_index,m.chunk_id)::integer hit_rank
  FROM matches m ORDER BY m.score DESC,m.chunk_index,m.chunk_id LIMIT p_limit
 )
 SELECT coalesce(jsonb_agg(jsonb_build_object(
   'document_id',r.document_id,'document_version_id',r.document_version_id,
   'chunk_id',r.chunk_id,'hit_rank',r.hit_rank,'score',r.score
 ) ORDER BY r.hit_rank),'[]'::jsonb)
 INTO hits FROM ranked r;
 n:=jsonb_array_length(hits);
 INSERT INTO knowledge.retrieval_runs(tenant_id,project_id,principal_id,collection_id,query_hash,query_length,method,top_k,result_count)
 VALUES(tenant,scoped_project,actor,p_collection_id,qhash,length(trim(p_query)),'fts',p_limit,n)
 RETURNING id INTO run_id;
 INSERT INTO knowledge.retrieval_hits(tenant_id,retrieval_run_id,document_id,document_version_id,chunk_id,rank,score)
 SELECT tenant,run_id,x.document_id,x.document_version_id,x.chunk_id,x.hit_rank,x.score
 FROM jsonb_to_recordset(hits) AS x(document_id uuid,document_version_id uuid,chunk_id uuid,hit_rank integer,score real);
 PERFORM gneuro_private.append_audit_source_event(tenant,scoped_project,NULL,actor,'knowledge.search','knowledge_retrieval_run',run_id,'succeeded',NULL,NULL,
  'knowledge','retrieval_runs',run_id,jsonb_build_object('query_hash',qhash,'result_count',n,'method','fts'),clock_timestamp());
 RETURN QUERY SELECT run_id,d.id,dv.id,c.id,c.chunk_index,d.title,s.source_uri,c.content,rh.score,
  jsonb_build_object('document_id',d.id,'document_version_id',dv.id,'source_id',s.id,'source_version_id',dv.source_version_id,
   'chunk_index',c.chunk_index,'content_hash',c.content_hash)
 FROM knowledge.retrieval_hits rh
 JOIN knowledge.document_chunks c ON c.tenant_id=rh.tenant_id AND c.id=rh.chunk_id
 JOIN knowledge.documents d ON d.tenant_id=rh.tenant_id AND d.id=rh.document_id
 JOIN knowledge.document_versions dv ON dv.tenant_id=rh.tenant_id AND dv.id=rh.document_version_id
 JOIN knowledge.sources s ON s.tenant_id=d.tenant_id AND s.id=d.source_id
 WHERE rh.tenant_id=tenant AND rh.retrieval_run_id=run_id AND knowledge.can_read_document(d.id)
 ORDER BY rh.rank;
END;
$fn$;
