-- ACL-first multilingual knowledge base. Full-text search only; pgvector is deliberately not installed.
CREATE SCHEMA knowledge;
REVOKE ALL ON SCHEMA knowledge FROM PUBLIC,anon,authenticated,service_role;
GRANT USAGE ON SCHEMA knowledge TO gpneuro_api;

CREATE TABLE knowledge.collections (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL REFERENCES core.tenants(id),
 project_id uuid, collection_key text NOT NULL CHECK(collection_key~'^[a-z0-9][a-z0-9._-]{0,95}$'),
 name text NOT NULL CHECK(length(name) BETWEEN 1 AND 200),
 visibility text NOT NULL CHECK(visibility IN ('tenant','project','private')),
 default_sensitivity text NOT NULL DEFAULT 'internal' CHECK(default_sensitivity IN ('internal','confidential','restricted')),
 created_by_principal_id uuid NOT NULL, status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','archived')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,collection_key),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,created_by_principal_id) REFERENCES identity.principals(tenant_id,id),
 CHECK((visibility='project' AND project_id IS NOT NULL) OR (visibility='tenant' AND project_id IS NULL) OR visibility='private')
);

CREATE TABLE knowledge.sources (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid,
 collection_id uuid NOT NULL, source_type text NOT NULL CHECK(source_type IN ('url','file','manual','api')),
 source_uri text NOT NULL CHECK(length(source_uri) BETWEEN 1 AND 2048),
 title text NOT NULL CHECK(length(title) BETWEEN 1 AND 512),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','active','paused','failed','archived')),
 created_by_principal_id uuid NOT NULL, metadata jsonb NOT NULL DEFAULT '{}'::jsonb
 CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=16384),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,collection_id,source_type,source_uri),
 FOREIGN KEY(tenant_id,collection_id) REFERENCES knowledge.collections(tenant_id,id),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,created_by_principal_id) REFERENCES identity.principals(tenant_id,id)
);

CREATE TABLE knowledge.source_versions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, source_id uuid NOT NULL,
 version integer NOT NULL CHECK(version>0), content_hash text NOT NULL CHECK(content_hash~'^[0-9a-f]{64}$'),
 byte_count bigint NOT NULL CHECK(byte_count>=0), metadata jsonb NOT NULL DEFAULT '{}'::jsonb
 CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=16384),
 created_by_principal_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,source_id,version), UNIQUE(tenant_id,source_id,content_hash),
 FOREIGN KEY(tenant_id,source_id) REFERENCES knowledge.sources(tenant_id,id),
 FOREIGN KEY(tenant_id,created_by_principal_id) REFERENCES identity.principals(tenant_id,id)
);

CREATE TABLE knowledge.documents (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid,
 collection_id uuid NOT NULL, source_id uuid NOT NULL, current_version_id uuid,
 title text NOT NULL CHECK(length(title) BETWEEN 1 AND 512),
 language text NOT NULL CHECK(language IN ('ru','en','simple')),
 sensitivity text NOT NULL CHECK(sensitivity IN ('internal','confidential','restricted')),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('draft','active','archived')),
 created_by_principal_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,source_id),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,collection_id) REFERENCES knowledge.collections(tenant_id,id),
 FOREIGN KEY(tenant_id,source_id) REFERENCES knowledge.sources(tenant_id,id),
 FOREIGN KEY(tenant_id,created_by_principal_id) REFERENCES identity.principals(tenant_id,id)
);

CREATE TABLE knowledge.document_versions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, document_id uuid NOT NULL,
 source_version_id uuid NOT NULL, version integer NOT NULL CHECK(version>0),
 body text NOT NULL CHECK(length(body)>0 AND octet_length(body)<=2097152),
 content_hash text NOT NULL CHECK(content_hash~'^[0-9a-f]{64}$'),
 metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=16384),
 created_by_principal_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,document_id,version),
 FOREIGN KEY(tenant_id,document_id) REFERENCES knowledge.documents(tenant_id,id),
 FOREIGN KEY(tenant_id,source_version_id) REFERENCES knowledge.source_versions(tenant_id,id),
 FOREIGN KEY(tenant_id,created_by_principal_id) REFERENCES identity.principals(tenant_id,id)
);
ALTER TABLE knowledge.documents ADD CONSTRAINT documents_current_version_fk
 FOREIGN KEY(tenant_id,current_version_id) REFERENCES knowledge.document_versions(tenant_id,id);

CREATE TABLE knowledge.document_chunks (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid,
 document_id uuid NOT NULL, document_version_id uuid NOT NULL, chunk_index integer NOT NULL CHECK(chunk_index>=0),
 content text NOT NULL CHECK(length(content) BETWEEN 1 AND 12000),
 language text NOT NULL CHECK(language IN ('ru','en','simple')),
 token_count integer NOT NULL CHECK(token_count BETWEEN 1 AND 5000),
 content_hash text NOT NULL CHECK(content_hash~'^[0-9a-f]{64}$'),
 search_vector tsvector GENERATED ALWAYS AS (
  CASE language WHEN 'ru' THEN to_tsvector('russian'::regconfig,content)
   WHEN 'en' THEN to_tsvector('english'::regconfig,content)
   ELSE to_tsvector('simple'::regconfig,content) END
 ) STORED,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,document_version_id,chunk_index),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,document_id) REFERENCES knowledge.documents(tenant_id,id),
 FOREIGN KEY(tenant_id,document_version_id) REFERENCES knowledge.document_versions(tenant_id,id)
);

CREATE TABLE knowledge.document_grants (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, document_id uuid NOT NULL,
 principal_id uuid NOT NULL, permission text NOT NULL CHECK(permission IN ('read','write','admin')),
 granted_by_principal_id uuid NOT NULL, expires_at timestamptz, revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,id),
 FOREIGN KEY(tenant_id,document_id) REFERENCES knowledge.documents(tenant_id,id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES identity.principals(tenant_id,id),
 FOREIGN KEY(tenant_id,granted_by_principal_id) REFERENCES identity.principals(tenant_id,id),
 CHECK(expires_at IS NULL OR expires_at>created_at)
);
CREATE UNIQUE INDEX knowledge_document_grants_active_uq
 ON knowledge.document_grants(tenant_id,document_id,principal_id,permission) WHERE revoked_at IS NULL;

CREATE TABLE knowledge.ingestion_jobs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid,
 collection_id uuid NOT NULL, source_id uuid, document_id uuid, source_version_id uuid, document_version_id uuid,
 requested_by_principal_id uuid NOT NULL, idempotency_key text NOT NULL CHECK(idempotency_key~'^[A-Za-z0-9._:-]{1,128}$'),
 status text NOT NULL CHECK(status IN ('running','succeeded','failed')),
 chunk_count integer NOT NULL DEFAULT 0 CHECK(chunk_count>=0), content_hash text CHECK(content_hash IS NULL OR content_hash~'^[0-9a-f]{64}$'),
 metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=16384),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id), UNIQUE(tenant_id,idempotency_key),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,collection_id) REFERENCES knowledge.collections(tenant_id,id),
 FOREIGN KEY(tenant_id,source_id) REFERENCES knowledge.sources(tenant_id,id),
 FOREIGN KEY(tenant_id,document_id) REFERENCES knowledge.documents(tenant_id,id),
 FOREIGN KEY(tenant_id,source_version_id) REFERENCES knowledge.source_versions(tenant_id,id),
 FOREIGN KEY(tenant_id,document_version_id) REFERENCES knowledge.document_versions(tenant_id,id),
 FOREIGN KEY(tenant_id,requested_by_principal_id) REFERENCES identity.principals(tenant_id,id)
);

CREATE TABLE knowledge.retrieval_runs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, project_id uuid,
 principal_id uuid NOT NULL, collection_id uuid, query_hash text NOT NULL CHECK(query_hash~'^[0-9a-f]{64}$'),
 query_length integer NOT NULL CHECK(query_length BETWEEN 1 AND 512),
 method text NOT NULL CHECK(method IN ('fts','hybrid')), top_k integer NOT NULL CHECK(top_k BETWEEN 1 AND 50),
 result_count integer NOT NULL DEFAULT 0 CHECK(result_count>=0), created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,id),
 FOREIGN KEY(tenant_id,project_id) REFERENCES core.projects(tenant_id,id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES identity.principals(tenant_id,id),
 FOREIGN KEY(tenant_id,collection_id) REFERENCES knowledge.collections(tenant_id,id)
);

CREATE TABLE knowledge.retrieval_hits (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, retrieval_run_id uuid NOT NULL,
 document_id uuid NOT NULL, document_version_id uuid NOT NULL, chunk_id uuid NOT NULL,
 rank integer NOT NULL CHECK(rank BETWEEN 1 AND 50), score real NOT NULL CHECK(score>=0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,id),
 UNIQUE(tenant_id,retrieval_run_id,chunk_id),
 FOREIGN KEY(tenant_id,retrieval_run_id) REFERENCES knowledge.retrieval_runs(tenant_id,id),
 FOREIGN KEY(tenant_id,document_id) REFERENCES knowledge.documents(tenant_id,id),
 FOREIGN KEY(tenant_id,document_version_id) REFERENCES knowledge.document_versions(tenant_id,id),
 FOREIGN KEY(tenant_id,chunk_id) REFERENCES knowledge.document_chunks(tenant_id,id)
);

CREATE INDEX knowledge_sources_collection_idx ON knowledge.sources(tenant_id,collection_id,status);
CREATE INDEX knowledge_source_versions_source_idx ON knowledge.source_versions(tenant_id,source_id,version DESC);
CREATE INDEX knowledge_documents_collection_idx ON knowledge.documents(tenant_id,collection_id,status);
CREATE INDEX knowledge_documents_project_idx ON knowledge.documents(tenant_id,project_id,status);
CREATE INDEX knowledge_document_versions_idx ON knowledge.document_versions(tenant_id,document_id,version DESC);
CREATE INDEX knowledge_chunks_doc_idx ON knowledge.document_chunks(tenant_id,document_id,document_version_id);
CREATE INDEX knowledge_chunks_search_gin ON knowledge.document_chunks USING gin(search_vector);
CREATE INDEX knowledge_document_grants_principal_idx ON knowledge.document_grants(tenant_id,principal_id) WHERE revoked_at IS NULL;
CREATE INDEX knowledge_ingestion_jobs_requester_idx ON knowledge.ingestion_jobs(tenant_id,requested_by_principal_id,created_at DESC);
CREATE INDEX knowledge_retrieval_runs_principal_idx ON knowledge.retrieval_runs(tenant_id,principal_id,created_at DESC);
CREATE INDEX knowledge_retrieval_hits_run_idx ON knowledge.retrieval_hits(tenant_id,retrieval_run_id,rank);

CREATE OR REPLACE FUNCTION knowledge.can_read_collection(p_collection_id uuid)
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
 IF c.visibility='tenant' THEN RETURN gneuro_private.api_has_tenant_role('viewer')
  OR identity.has_capability('knowledge:read',NULL); END IF;
 IF c.visibility='project' THEN RETURN gneuro_private.api_can_access_project(c.project_id,'viewer')
  OR identity.has_capability('knowledge:read',c.project_id); END IF;
 RETURN false;
END;
$fn$;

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

CREATE OR REPLACE FUNCTION knowledge.can_read_document(p_document_id uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE d record; actor uuid;
BEGIN
 actor:=gneuro_private.api_current_principal_id();
 IF actor IS NULL THEN RETURN false; END IF;
 SELECT x.*,c.created_by_principal_id collection_creator INTO d
 FROM knowledge.documents x JOIN knowledge.collections c ON c.tenant_id=x.tenant_id AND c.id=x.collection_id
 WHERE x.tenant_id=gneuro_private.api_current_tenant_id() AND x.id=p_document_id
  AND x.status='active' AND c.status='active';
 IF NOT FOUND THEN RETURN false; END IF;
 IF d.sensitivity='restricted' THEN
  RETURN EXISTS(SELECT 1 FROM knowledge.document_grants g WHERE g.tenant_id=d.tenant_id
   AND g.document_id=d.id AND g.principal_id=actor AND g.revoked_at IS NULL
   AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
   AND g.permission IN ('read','write','admin'));
 END IF;
 IF d.sensitivity='confidential' THEN
  RETURN d.created_by_principal_id=actor OR d.collection_creator=actor
   OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner')
   OR (d.project_id IS NOT NULL AND gneuro_private.api_can_access_project(d.project_id,'admin'))
   OR EXISTS(SELECT 1 FROM knowledge.document_grants g WHERE g.tenant_id=d.tenant_id
    AND g.document_id=d.id AND g.principal_id=actor AND g.revoked_at IS NULL
    AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
    AND g.permission IN ('read','write','admin'));
 END IF;
 RETURN knowledge.can_read_collection(d.collection_id)
  OR EXISTS(SELECT 1 FROM knowledge.document_grants g WHERE g.tenant_id=d.tenant_id
   AND g.document_id=d.id AND g.principal_id=actor AND g.revoked_at IS NULL
   AND (g.expires_at IS NULL OR g.expires_at>statement_timestamp())
   AND g.permission IN ('read','write','admin'));
END;
$fn$;

CREATE OR REPLACE FUNCTION knowledge.can_read_source(p_source_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=''
AS $fn$
 SELECT EXISTS(SELECT 1 FROM knowledge.sources s WHERE s.tenant_id=gneuro_private.api_current_tenant_id()
  AND s.id=p_source_id AND knowledge.can_read_collection(s.collection_id));
$fn$;

CREATE OR REPLACE FUNCTION knowledge.prevent_immutable_change()
RETURNS trigger LANGUAGE plpgsql SET search_path=''
AS $fn$
BEGIN RAISE EXCEPTION '% is append-only; % forbidden',TG_TABLE_NAME,TG_OP USING ERRCODE='55000'; END;
$fn$;
CREATE TRIGGER source_versions_immutable BEFORE UPDATE OR DELETE ON knowledge.source_versions
 FOR EACH ROW EXECUTE FUNCTION knowledge.prevent_immutable_change();
CREATE TRIGGER document_versions_immutable BEFORE UPDATE OR DELETE ON knowledge.document_versions
 FOR EACH ROW EXECUTE FUNCTION knowledge.prevent_immutable_change();
CREATE TRIGGER document_chunks_immutable BEFORE UPDATE OR DELETE ON knowledge.document_chunks
 FOR EACH ROW EXECUTE FUNCTION knowledge.prevent_immutable_change();
CREATE TRIGGER retrieval_runs_immutable BEFORE UPDATE OR DELETE ON knowledge.retrieval_runs
 FOR EACH ROW EXECUTE FUNCTION knowledge.prevent_immutable_change();
CREATE TRIGGER retrieval_hits_immutable BEFORE UPDATE OR DELETE ON knowledge.retrieval_hits
 FOR EACH ROW EXECUTE FUNCTION knowledge.prevent_immutable_change();

CREATE OR REPLACE FUNCTION knowledge.create_collection(
 p_collection_key text,p_name text,p_visibility text,p_default_sensitivity text DEFAULT 'internal',
 p_project_id uuid DEFAULT NULL
)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE tenant uuid; actor uuid; new_id uuid;
BEGIN
 tenant:=gneuro_private.api_current_tenant_id(); actor:=gneuro_private.api_current_principal_id();
 IF tenant IS NULL OR actor IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
 IF p_collection_key IS NULL OR p_visibility IS NULL OR p_default_sensitivity IS NULL OR p_collection_key !~ '^[a-z0-9][a-z0-9._-]{0,95}$'
  OR p_name IS NULL OR length(p_name) NOT BETWEEN 1 AND 200
  OR p_visibility NOT IN ('tenant','project','private')
  OR p_default_sensitivity NOT IN ('internal','confidential','restricted')
  OR (p_visibility='project' AND p_project_id IS NULL)
  OR (p_visibility='tenant' AND p_project_id IS NOT NULL) THEN
  RAISE EXCEPTION 'invalid collection definition' USING ERRCODE='22023';
 END IF;
 IF NOT (gneuro_private.api_has_tenant_role('owner') OR gneuro_private.api_has_tenant_role('admin')
  OR (p_project_id IS NOT NULL AND gneuro_private.api_can_access_project(p_project_id,'admin'))) THEN
  RAISE EXCEPTION 'collection creation requires tenant/project admin' USING ERRCODE='42501';
 END IF;
 INSERT INTO knowledge.collections(tenant_id,project_id,collection_key,name,visibility,default_sensitivity,created_by_principal_id)
 VALUES(tenant,p_project_id,p_collection_key,p_name,p_visibility,p_default_sensitivity,actor) RETURNING id INTO new_id;
 PERFORM gneuro_private.append_audit_source_event(tenant,p_project_id,NULL,actor,'knowledge.collection_created',
  'knowledge_collection',new_id,'recorded',NULL,NULL,'knowledge','collections',new_id,
  jsonb_build_object('visibility',p_visibility,'sensitivity',p_default_sensitivity),clock_timestamp());
 RETURN new_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION knowledge.grant_document_access(
 p_document_id uuid,p_principal_id uuid,p_permission text,p_expires_at timestamptz DEFAULT NULL
)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE d record; actor uuid; grant_id uuid; old_expiry timestamptz;
BEGIN
 actor:=gneuro_private.api_current_principal_id();
 SELECT x.*,c.project_id INTO d FROM knowledge.documents x JOIN knowledge.collections c
  ON c.tenant_id=x.tenant_id AND c.id=x.collection_id
 WHERE x.tenant_id=gneuro_private.api_current_tenant_id() AND x.id=p_document_id FOR UPDATE OF x;
 IF NOT FOUND THEN RAISE EXCEPTION 'document not found' USING ERRCODE='P0002'; END IF;
 IF NOT (gneuro_private.api_has_tenant_role('owner') OR gneuro_private.api_has_tenant_role('admin')
  OR (d.project_id IS NOT NULL AND gneuro_private.api_can_access_project(d.project_id,'admin'))) THEN
  RAISE EXCEPTION 'document grant requires tenant/project admin' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM identity.principals p WHERE p.tenant_id=d.tenant_id AND p.id=p_principal_id AND p.status='active')
  OR p_permission IS NULL OR p_permission NOT IN ('read','write','admin') OR (p_expires_at IS NOT NULL AND p_expires_at<=clock_timestamp()) THEN
  RAISE EXCEPTION 'invalid document grant' USING ERRCODE='22023';
 END IF;
 SELECT g.id,g.expires_at INTO grant_id,old_expiry FROM knowledge.document_grants g
 WHERE g.tenant_id=d.tenant_id AND g.document_id=p_document_id AND g.principal_id=p_principal_id
  AND g.permission=p_permission AND g.revoked_at IS NULL FOR UPDATE;
 IF FOUND THEN
  IF old_expiry IS NULL OR old_expiry>clock_timestamp() THEN RETURN grant_id; END IF;
  UPDATE knowledge.document_grants SET revoked_at=clock_timestamp() WHERE id=grant_id;
 END IF;
 INSERT INTO knowledge.document_grants(tenant_id,document_id,principal_id,permission,granted_by_principal_id,expires_at)
 VALUES(d.tenant_id,p_document_id,p_principal_id,p_permission,actor,p_expires_at) RETURNING id INTO grant_id;
 PERFORM gneuro_private.append_audit_source_event(d.tenant_id,d.project_id,NULL,actor,'knowledge.document_access_granted',
  'knowledge_document_grant',grant_id,'recorded',NULL,NULL,'knowledge','document_grants',gen_random_uuid(),
  jsonb_build_object('document_id',p_document_id,'principal_id',p_principal_id,'permission',p_permission),clock_timestamp());
 RETURN grant_id;
END;
$fn$;

CREATE OR REPLACE FUNCTION knowledge.revoke_document_access(p_grant_id uuid)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE g record; actor uuid;
BEGIN
 actor:=gneuro_private.api_current_principal_id();
 SELECT x.*,d.project_id INTO g FROM knowledge.document_grants x JOIN knowledge.documents d
  ON d.tenant_id=x.tenant_id AND d.id=x.document_id
 WHERE x.tenant_id=gneuro_private.api_current_tenant_id() AND x.id=p_grant_id FOR UPDATE OF x;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT (gneuro_private.api_has_tenant_role('owner') OR gneuro_private.api_has_tenant_role('admin')
  OR (g.project_id IS NOT NULL AND gneuro_private.api_can_access_project(g.project_id,'admin'))) THEN
  RAISE EXCEPTION 'document grant revocation requires tenant/project admin' USING ERRCODE='42501';
 END IF;
 UPDATE knowledge.document_grants SET revoked_at=clock_timestamp() WHERE id=p_grant_id AND revoked_at IS NULL;
 PERFORM gneuro_private.append_audit_source_event(g.tenant_id,g.project_id,NULL,actor,'knowledge.document_access_revoked',
  'knowledge_document_grant',p_grant_id,'recorded',NULL,NULL,'knowledge','document_grants',gen_random_uuid(),
  jsonb_build_object('document_id',g.document_id,'principal_id',g.principal_id),clock_timestamp());
END;
$fn$;

CREATE OR REPLACE FUNCTION knowledge.ingest_document(
 p_collection_id uuid,p_source_type text,p_source_uri text,p_title text,p_language text,
 p_sensitivity text,p_chunks jsonb,p_metadata jsonb,p_idempotency_key text
)
RETURNS TABLE(ingestion_job_id uuid,document_id uuid,document_version_id uuid,source_version_id uuid,chunk_count integer,content_hash text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=''
AS $fn$
DECLARE tenant uuid; actor uuid; col record; src uuid; doc uuid; srcver uuid; docver uuid; job uuid;
 current_ver uuid; hash text; body text; chunks integer; total_bytes bigint; source_ver integer; doc_ver integer; sens text; old_job record;
BEGIN
 tenant:=gneuro_private.api_current_tenant_id(); actor:=gneuro_private.api_current_principal_id();
 IF tenant IS NULL OR actor IS NULL THEN RAISE EXCEPTION 'missing principal context' USING ERRCODE='28000'; END IF;
 IF NOT (gneuro_private.api_has_tenant_role('owner') OR gneuro_private.api_has_tenant_role('admin')
  OR EXISTS(SELECT 1 FROM knowledge.collections c WHERE c.tenant_id=tenant AND c.id=p_collection_id
    AND c.project_id IS NOT NULL AND gneuro_private.api_can_access_project(c.project_id,'admin'))
  OR gneuro_private.api_has_scope('knowledge:write')) THEN RAISE EXCEPTION 'missing knowledge:write scope' USING ERRCODE='42501'; END IF;
 SELECT c.* INTO col FROM knowledge.collections c WHERE c.tenant_id=tenant AND c.id=p_collection_id AND c.status='active' FOR UPDATE;
 IF NOT FOUND OR NOT knowledge.can_write_collection(p_collection_id) THEN RAISE EXCEPTION 'collection is not writable' USING ERRCODE='42501'; END IF;
 IF p_source_type IS NULL OR p_source_type NOT IN ('url','file','manual','api') OR p_source_uri IS NULL OR length(p_source_uri) NOT BETWEEN 1 AND 2048
  OR lower(p_source_uri) ~ '[?&](access_token|token|key|api_key|password|secret|authorization)='
  OR p_source_uri ~ '://[^/@:]+:[^/@]+@'
  OR p_title IS NULL OR length(p_title) NOT BETWEEN 1 AND 512 OR p_language IS NULL OR p_language NOT IN ('ru','en','simple')
  OR (p_sensitivity IS NOT NULL AND p_sensitivity NOT IN ('internal','confidential','restricted'))
  OR p_idempotency_key IS NULL OR p_idempotency_key !~ '^[A-Za-z0-9._:-]{1,128}$'
  OR p_chunks IS NULL OR jsonb_typeof(p_chunks)<>'array' OR jsonb_array_length(p_chunks) NOT BETWEEN 1 AND 1000
  OR p_metadata IS NULL OR jsonb_typeof(p_metadata)<>'object' OR octet_length(p_metadata::text)>16384
  OR p_metadata ?| ARRAY['password','token','secret','api_key','authorization','cookie'] THEN
  RAISE EXCEPTION 'invalid ingestion request' USING ERRCODE='22023';
 END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_chunks) e WHERE jsonb_typeof(e.value)<>'object'
  OR jsonb_typeof(e.value->'content') IS DISTINCT FROM 'string'
  OR length(e.value->>'content') NOT BETWEEN 1 AND 12000
  OR (e.value ? 'token_count' AND (jsonb_typeof(e.value->'token_count') IS DISTINCT FROM 'number'
    OR (e.value->>'token_count') !~ '^[0-9]{1,5}$' OR (e.value->>'token_count')::integer NOT BETWEEN 1 AND 5000))) THEN
  RAISE EXCEPTION 'invalid chunk payload' USING ERRCODE='22023';
 END IF;
 SELECT string_agg(e.value->>'content',E'\n\n' ORDER BY e.ordinality),count(*)::integer,
  sum(octet_length(e.value->>'content'))::bigint INTO body,chunks,total_bytes
 FROM jsonb_array_elements(p_chunks) WITH ORDINALITY e(value,ordinality);
 IF total_bytes>2097152 THEN RAISE EXCEPTION 'document exceeds 2 MiB limit' USING ERRCODE='22023'; END IF;
 sens:=coalesce(p_sensitivity,col.default_sensitivity);
 IF (CASE sens WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END)
  < (CASE col.default_sensitivity WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END) THEN
  RAISE EXCEPTION 'document sensitivity cannot be lower than collection default' USING ERRCODE='22023';
 END IF;
 hash:=encode(extensions.digest(convert_to(body,'UTF8'),'sha256'),'hex');
 PERFORM pg_advisory_xact_lock(hashtextextended(tenant::text||':'||p_idempotency_key,0));
 SELECT j.* INTO old_job FROM knowledge.ingestion_jobs j WHERE j.tenant_id=tenant AND j.idempotency_key=p_idempotency_key FOR UPDATE;
 IF FOUND THEN
  IF old_job.status<>'succeeded' THEN RAISE EXCEPTION 'idempotency key already in progress/failed' USING ERRCODE='55000'; END IF;
  RETURN QUERY SELECT old_job.id,old_job.document_id,old_job.document_version_id,old_job.source_version_id,old_job.chunk_count,old_job.content_hash;
  RETURN;
 END IF;
 SELECT s.id INTO src FROM knowledge.sources s WHERE s.tenant_id=tenant AND s.collection_id=p_collection_id
  AND s.source_type=p_source_type AND s.source_uri=p_source_uri FOR UPDATE;
 IF NOT FOUND THEN
  INSERT INTO knowledge.sources(tenant_id,project_id,collection_id,source_type,source_uri,title,status,created_by_principal_id,metadata)
  VALUES(tenant,col.project_id,p_collection_id,p_source_type,p_source_uri,p_title,'active',actor,p_metadata) RETURNING id INTO src;
 ELSE
  UPDATE knowledge.sources SET title=p_title,status='active',metadata=p_metadata,updated_at=clock_timestamp() WHERE id=src;
 END IF;
 INSERT INTO knowledge.ingestion_jobs(tenant_id,project_id,collection_id,source_id,requested_by_principal_id,idempotency_key,status,chunk_count,content_hash,metadata)
 VALUES(tenant,col.project_id,p_collection_id,src,actor,p_idempotency_key,'running',chunks,hash,p_metadata) RETURNING id INTO job;
 SELECT sv.id INTO srcver FROM knowledge.source_versions sv WHERE sv.tenant_id=tenant AND sv.source_id=src AND sv.content_hash=hash;
 IF NOT FOUND THEN
  SELECT coalesce(max(version),0)+1 INTO source_ver FROM knowledge.source_versions WHERE tenant_id=tenant AND source_id=src;
  INSERT INTO knowledge.source_versions(tenant_id,source_id,version,content_hash,byte_count,metadata,created_by_principal_id)
  VALUES(tenant,src,source_ver,hash,total_bytes,p_metadata,actor) RETURNING id INTO srcver;
 END IF;
 SELECT d.id,d.current_version_id INTO doc,current_ver FROM knowledge.documents d WHERE d.tenant_id=tenant AND d.source_id=src FOR UPDATE;
 IF NOT FOUND THEN
  INSERT INTO knowledge.documents(tenant_id,project_id,collection_id,source_id,title,language,sensitivity,status,created_by_principal_id)
  VALUES(tenant,col.project_id,p_collection_id,src,p_title,p_language,sens,'active',actor) RETURNING id INTO doc;
  current_ver:=NULL;
 END IF;
 IF current_ver IS NOT NULL AND EXISTS(SELECT 1 FROM knowledge.document_versions dv WHERE dv.tenant_id=tenant AND dv.id=current_ver AND dv.content_hash=hash) THEN
  docver:=current_ver;
 ELSE
  SELECT coalesce(max(dv.version),0)+1 INTO doc_ver FROM knowledge.document_versions dv WHERE dv.tenant_id=tenant AND dv.document_id=doc;
  INSERT INTO knowledge.document_versions(tenant_id,document_id,source_version_id,version,body,content_hash,metadata,created_by_principal_id)
  VALUES(tenant,doc,srcver,doc_ver,body,hash,p_metadata,actor) RETURNING id INTO docver;
  INSERT INTO knowledge.document_chunks(tenant_id,project_id,document_id,document_version_id,chunk_index,content,language,token_count,content_hash)
  SELECT tenant,col.project_id,doc,docver,(e.ordinality-1)::integer,e.value->>'content',p_language,
   coalesce((e.value->>'token_count')::integer,greatest(1,ceil(length(e.value->>'content')/4.0)::integer)),
   encode(extensions.digest(convert_to(e.value->>'content','UTF8'),'sha256'),'hex')
  FROM jsonb_array_elements(p_chunks) WITH ORDINALITY e(value,ordinality);
 END IF;
 UPDATE knowledge.documents SET current_version_id=docver,title=p_title,language=p_language,sensitivity=sens,status='active',updated_at=clock_timestamp()
 WHERE tenant_id=tenant AND id=doc;
 UPDATE knowledge.ingestion_jobs SET document_id=doc,source_version_id=srcver,document_version_id=docver,status='succeeded',updated_at=clock_timestamp()
 WHERE id=job;
 PERFORM gneuro_private.append_audit_source_event(tenant,col.project_id,NULL,actor,'knowledge.document_ingested','knowledge_document',doc,'succeeded',NULL,NULL,
  'knowledge','ingestion_jobs',job,jsonb_build_object('document_version_id',docver,'source_version_id',srcver,'chunk_count',chunks,'content_hash',hash),clock_timestamp());
 RETURN QUERY SELECT job,doc,docver,srcver,chunks,hash;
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

DO $rls$
DECLARE t record;
BEGIN
 FOR t IN SELECT tablename FROM pg_tables WHERE schemaname='knowledge' LOOP
  EXECUTE format('ALTER TABLE knowledge.%I ENABLE ROW LEVEL SECURITY',t.tablename);
  EXECUTE format('ALTER TABLE knowledge.%I FORCE ROW LEVEL SECURITY',t.tablename);
 END LOOP;
END
$rls$;

CREATE POLICY collections_select ON knowledge.collections FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_collection(id));
CREATE POLICY sources_select ON knowledge.sources FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_source(id));
CREATE POLICY source_versions_select ON knowledge.source_versions FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_source(source_id));
CREATE POLICY documents_select ON knowledge.documents FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_document(id));
CREATE POLICY document_versions_select ON knowledge.document_versions FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_document(document_id));
CREATE POLICY document_chunks_select ON knowledge.document_chunks FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND knowledge.can_read_document(document_id));
CREATE POLICY document_grants_select ON knowledge.document_grants FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND
  (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner')));
CREATE POLICY ingestion_jobs_select ON knowledge.ingestion_jobs FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND
  (requested_by_principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner')));
CREATE POLICY retrieval_runs_select ON knowledge.retrieval_runs FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND
  (principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner')));
CREATE POLICY retrieval_hits_select ON knowledge.retrieval_hits FOR SELECT TO gpneuro_api
 USING(tenant_id=gneuro_private.api_current_tenant_id() AND EXISTS(
  SELECT 1 FROM knowledge.retrieval_runs r WHERE r.tenant_id=knowledge.retrieval_hits.tenant_id
   AND r.id=knowledge.retrieval_hits.retrieval_run_id
   AND (r.principal_id=gneuro_private.api_current_principal_id() OR gneuro_private.api_has_tenant_role('admin') OR gneuro_private.api_has_tenant_role('owner'))));

GRANT SELECT ON ALL TABLES IN SCHEMA knowledge TO gpneuro_api;
GRANT EXECUTE ON FUNCTION knowledge.can_read_collection(uuid),knowledge.can_write_collection(uuid),
 knowledge.can_read_document(uuid),knowledge.can_read_source(uuid) TO gpneuro_api;
GRANT EXECUTE ON FUNCTION knowledge.create_collection(text,text,text,text,uuid),
 knowledge.grant_document_access(uuid,uuid,text,timestamptz),knowledge.revoke_document_access(uuid),
 knowledge.ingest_document(uuid,text,text,text,text,text,jsonb,jsonb,text),
 knowledge.search_chunks(text,uuid,uuid,integer) TO gpneuro_api;
REVOKE ALL ON ALL TABLES IN SCHEMA knowledge FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA knowledge FROM PUBLIC,anon,authenticated,service_role;

CREATE OR REPLACE FUNCTION identity.issue_credential(
  p_principal_id uuid,p_credential_kind text,p_scopes text[],p_ttl_seconds integer
)
RETURNS TABLE(credential_id uuid,token text,token_prefix text,expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $fn$
DECLARE
  v_principal record;
  v_scopes text[];
  v_token text;
  v_id uuid;
  v_expires timestamptz;
  v_allowed text[] := ARRAY[
    'tasks:read','tasks:write','memory:read','memory:write','models:call',
    'ops:command:read','ops:command:submit','ops:command:execute',
    'ops:node:telemetry','ops:node:outbox','audit:write','knowledge:read','knowledge:write'
  ];
BEGIN
  IF NOT gneuro_private.api_has_tenant_role('owner') THEN
    RAISE EXCEPTION 'only tenant owner may issue credentials' USING ERRCODE='42501';
  END IF;
  IF p_credential_kind IS NULL OR p_credential_kind NOT IN ('agent_bearer','node_bearer','service_bearer')
     OR p_scopes IS NULL OR cardinality(p_scopes) NOT BETWEEN 1 AND 20
     OR p_ttl_seconds IS NULL OR p_ttl_seconds NOT BETWEEN 60 AND 31536000 THEN
    RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
  END IF;
  SELECT p.* INTO v_principal FROM identity.principals p
  WHERE p.tenant_id=gneuro_private.api_current_tenant_id()
    AND p.id=p_principal_id AND p.status='active'
  FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'active machine principal not found' USING ERRCODE='P0002'; END IF;

  IF (p_credential_kind='agent_bearer' AND v_principal.principal_type<>'agent')
     OR (p_credential_kind='node_bearer' AND v_principal.principal_type<>'node')
     OR (p_credential_kind='service_bearer' AND v_principal.principal_type<>'service') THEN
    RAISE EXCEPTION 'credential kind does not match principal type' USING ERRCODE='22023';
  END IF;

  SELECT array_agg(s ORDER BY s) INTO v_scopes
  FROM (SELECT DISTINCT unnest(p_scopes) AS s) q;
  IF cardinality(v_scopes)<>cardinality(p_scopes)
     OR EXISTS (SELECT 1 FROM unnest(v_scopes) s WHERE s IS NULL OR NOT (s=ANY(v_allowed))) THEN
    RAISE EXCEPTION 'unknown or duplicate credential scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='node_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s NOT IN ('ops:command:read','ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'node credential contains non-node scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='agent_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'agent credential contains node-only scope' USING ERRCODE='22023';
  END IF;
  IF p_credential_kind='service_bearer'
     AND EXISTS (SELECT 1 FROM unnest(v_scopes) s
       WHERE s IN ('ops:command:execute','ops:node:telemetry','ops:node:outbox')) THEN
    RAISE EXCEPTION 'service credential contains node-only scope' USING ERRCODE='22023';
  END IF;

  IF p_credential_kind IN ('agent_bearer','service_bearer') AND NOT EXISTS (
    SELECT 1 FROM agents.agent_instances ai
    WHERE ai.tenant_id=v_principal.tenant_id AND ai.principal_id=v_principal.id
      AND ((p_credential_kind='agent_bearer' AND ai.runtime_kind IN ('local','cloud'))
        OR (p_credential_kind='service_bearer' AND ai.runtime_kind='service'))
      AND ai.status<>'revoked'
  ) THEN RAISE EXCEPTION 'active Agent Instance must be provisioned before credential issue' USING ERRCODE='55000'; END IF;
  IF p_credential_kind='node_bearer' AND NOT EXISTS (
    SELECT 1 FROM ops.nodes n
    WHERE n.tenant_id=v_principal.tenant_id AND n.principal_id=v_principal.id AND n.enabled
  ) THEN RAISE EXCEPTION 'node must be registered and enabled before credential issue' USING ERRCODE='55000'; END IF;

  v_token := 'gpn_' || rtrim(
    translate(encode(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()),'base64'),'+/','-_'),'='
  );
  v_expires := clock_timestamp()+make_interval(secs=>p_ttl_seconds);
  INSERT INTO identity.credentials (
    tenant_id,principal_id,credential_kind,token_prefix,token_hash,scopes,
    expires_at,created_by_principal_id
  ) VALUES (
    v_principal.tenant_id,v_principal.id,p_credential_kind,left(v_token,12),
    extensions.digest(convert_to(v_token,'UTF8'),'sha256'),v_scopes,
    v_expires,gneuro_private.api_current_principal_id()
  ) RETURNING id INTO v_id;

  PERFORM audit.record_event(NULL,NULL,'credential.issued','credential',v_id,'recorded',NULL,NULL,
    jsonb_build_object('credential_kind',p_credential_kind,'token_prefix',left(v_token,12),
      'scopes',to_jsonb(v_scopes),'expires_at',v_expires));
  RETURN QUERY SELECT v_id,v_token,left(v_token,12),v_expires;
END;
$fn$;
