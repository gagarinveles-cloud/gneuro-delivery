-- Rollback-only ACL, provenance, multilingual FTS and immutable-version acceptance test.
BEGIN;

GRANT gpneuro_api_login TO postgres;
SELECT set_config('test.tenant_id',(SELECT id::text FROM core.tenants WHERE tenant_key='gp-neuro'),true);
SELECT set_config('test.owner_id',(SELECT principal_id::text FROM identity.role_bindings WHERE role_key='owner' AND revoked_at IS NULL LIMIT 1),true);

SET LOCAL ROLE gpneuro_api_login;
SELECT set_config('app.tenant_id',current_setting('test.tenant_id'),true);
SELECT set_config('app.principal_id',current_setting('test.owner_id'),true);
SELECT set_config('app.scopes','[]',true);

DO $knowledge_owner$
DECLARE
 v_agent uuid; v_collection uuid; v_private uuid; v_ru record; v_en record; v_restricted record;
 v_private_doc record; v_new record; v_again record; v_agent_write record; v_run uuid; v_count integer; v_cap uuid; v_write_cap uuid; v_grant uuid;
BEGIN
 v_agent:=identity.create_machine_principal('agent:knowledge-acl-test','agent','Knowledge ACL Test Agent');
 PERFORM set_config('test.knowledge_agent_id',v_agent::text,true);
 v_collection:=knowledge.create_collection('knowledge-tenant-test','Tenant Knowledge','tenant','internal',NULL);
 v_private:=knowledge.create_collection('knowledge-private-test','Private Knowledge','private','internal',NULL);
 PERFORM set_config('test.knowledge_collection_id',v_collection::text,true);
 PERFORM set_config('test.knowledge_private_collection_id',v_private::text,true);

 SELECT * INTO v_ru FROM knowledge.ingest_document(
  v_collection,'manual','manual://kb/ru/first','Русская база знаний','ru','internal',
  '[{"content":"Искусственный интеллект анализирует документы и помогает агентам выполнять задачи."},{"content":"GP-neuro управляет агентами и общей памятью."}]'::jsonb,
  '{"origin":"acceptance-test"}'::jsonb,'kb-ru-v1'
 );
 IF v_ru.document_id IS NULL OR v_ru.chunk_count<>2 THEN RAISE EXCEPTION 'Russian document ingestion failed'; END IF;
 PERFORM set_config('test.knowledge_ru_document_id',v_ru.document_id::text,true);
 PERFORM set_config('test.knowledge_ru_version_id',v_ru.document_version_id::text,true);

 SELECT * INTO v_again FROM knowledge.ingest_document(
  v_collection,'manual','manual://kb/ru/first','Русская база знаний','ru','internal',
  '[{"content":"Искусственный интеллект анализирует документы и помогает агентам выполнять задачи."},{"content":"GP-neuro управляет агентами и общей памятью."}]'::jsonb,
  '{"origin":"acceptance-test"}'::jsonb,'kb-ru-v1'
 );
 IF v_again.document_version_id<>v_ru.document_version_id OR v_again.ingestion_job_id<>v_ru.ingestion_job_id THEN
  RAISE EXCEPTION 'ingestion idempotency failed';
 END IF;

 SELECT * INTO v_en FROM knowledge.ingest_document(
  v_collection,'manual','manual://kb/en/first','English knowledge base','en','internal',
  '[{"content":"Neural agents retrieve knowledge from documents using full text search."}]'::jsonb,
  '{"origin":"acceptance-test"}'::jsonb,'kb-en-v1'
 );
 IF v_en.document_id IS NULL THEN RAISE EXCEPTION 'English document ingestion failed'; END IF;

 SELECT * INTO v_private_doc FROM knowledge.ingest_document(
  v_private,'manual','manual://kb/private/first','Private knowledge','en','internal',
  '[{"content":"private phrase only visible to the collection creator"}]'::jsonb,
  '{"origin":"acceptance-test"}'::jsonb,'kb-private-v1'
 );
 PERFORM set_config('test.knowledge_private_doc_id',v_private_doc.document_id::text,true);

 SELECT count(*) INTO v_count FROM knowledge.search_chunks('искусственный интеллект',v_collection,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'Russian full-text search returned no result'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('neural agents retrieve knowledge',v_collection,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'English full-text search returned no result'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('private phrase',v_private,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'collection creator cannot read private collection'; END IF;

 SELECT * INTO v_restricted FROM knowledge.ingest_document(
  v_collection,'manual','manual://kb/restricted/first','Restricted knowledge','en','restricted',
  '[{"content":"restricted phrase with confidential research material"}]'::jsonb,
  '{"origin":"acceptance-test"}'::jsonb,'kb-restricted-v1'
 );
 PERFORM set_config('test.knowledge_restricted_doc_id',v_restricted.document_id::text,true);
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('restricted phrase',v_collection,NULL,10);
 IF v_count<>0 THEN RAISE EXCEPTION 'restricted content leaked to tenant owner without explicit grant'; END IF;

 SELECT * INTO v_new FROM knowledge.ingest_document(
  v_collection,'manual','manual://kb/ru/first','Русская база знаний','ru','internal',
  '[{"content":"Новая версия документа содержит обновлённые сведения о поиске."}]'::jsonb,
  '{"origin":"acceptance-test","revision":2}'::jsonb,'kb-ru-v2'
 );
 IF v_new.document_version_id=v_ru.document_version_id THEN RAISE EXCEPTION 'new source content did not create a new document version'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('искусственный интеллект',v_collection,NULL,10);
 IF v_count<>0 THEN RAISE EXCEPTION 'obsolete document chunks remained searchable'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('новая версия документа',v_collection,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'new document version is not searchable'; END IF;

 v_cap:=identity.grant_capability(v_agent,NULL,'knowledge:read','allow','{}'::jsonb,NULL);
 v_write_cap:=identity.grant_capability(v_agent,NULL,'knowledge:write','allow','{}'::jsonb,NULL);
 PERFORM set_config('app.principal_id',v_agent::text,true);
 PERFORM set_config('app.scopes','["knowledge:read","knowledge:write"]',true);
 IF knowledge.can_write_collection(v_private) THEN RAISE EXCEPTION 'tenant write capability incorrectly grants access to private collection'; END IF;
 BEGIN
  PERFORM 1 FROM knowledge.ingest_document(v_private,'manual','manual://kb/private/agent-write','Unauthorized private write','en','internal',
   '[{"content":"should not be ingested"}]'::jsonb,'{}'::jsonb,'kb-private-agent-write');
  RAISE EXCEPTION 'agent with tenant-wide write capability wrote to private collection';
 EXCEPTION WHEN insufficient_privilege THEN NULL;
 END;
 SELECT * INTO v_agent_write FROM knowledge.ingest_document(v_collection,'manual','manual://kb/agent-write','Agent written knowledge','en','internal',
  '[{"content":"agent can write to tenant collection when granted knowledge write"}]'::jsonb,'{}'::jsonb,'kb-agent-write-v1');
 IF v_agent_write.document_id IS NULL THEN RAISE EXCEPTION 'knowledge:write capability did not permit tenant collection ingestion'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('новая версия документа',v_collection,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'agent with tenant knowledge capability cannot read tenant collection'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('private phrase',v_private,NULL,10);
 IF v_count<>0 THEN RAISE EXCEPTION 'agent read private collection without explicit document grant'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('restricted phrase',v_collection,NULL,10);
 IF v_count<>0 THEN RAISE EXCEPTION 'agent read restricted document without explicit document grant'; END IF;

 PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
 PERFORM set_config('app.scopes','[]',true);
 v_grant:=knowledge.grant_document_access(v_restricted.document_id,v_agent,'read',NULL);
 PERFORM set_config('app.principal_id',v_agent::text,true);
 PERFORM set_config('app.scopes','["knowledge:read"]',true);
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('restricted phrase',v_collection,NULL,10);
 IF v_count=0 THEN RAISE EXCEPTION 'explicit document grant did not enable restricted retrieval'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.documents WHERE id=v_private_doc.document_id;
 IF v_count<>0 THEN RAISE EXCEPTION 'RLS exposed private document row'; END IF;
 SELECT count(*) INTO v_count FROM knowledge.documents WHERE id=v_restricted.document_id;
 IF v_count<>1 THEN RAISE EXCEPTION 'RLS failed to expose explicitly granted restricted document'; END IF;

 PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
 PERFORM set_config('app.scopes','[]',true);
 PERFORM knowledge.revoke_document_access(v_grant);
 PERFORM set_config('app.principal_id',v_agent::text,true);
 PERFORM set_config('app.scopes','["knowledge:read"]',true);
 SELECT count(*) INTO v_count FROM knowledge.search_chunks('restricted phrase',v_collection,NULL,10);
 IF v_count<>0 THEN RAISE EXCEPTION 'revoked document grant remained effective'; END IF;

 PERFORM set_config('app.tenant_id',gen_random_uuid()::text,true);
 IF knowledge.can_read_document(v_ru.document_id) THEN RAISE EXCEPTION 'cross-tenant document read was allowed'; END IF;
 PERFORM set_config('app.tenant_id',current_setting('test.tenant_id'),true);
 PERFORM set_config('app.principal_id',current_setting('test.owner_id'),true);
 PERFORM set_config('app.scopes','[]',true);

 SELECT id INTO v_run FROM knowledge.retrieval_runs WHERE principal_id=v_agent ORDER BY created_at DESC LIMIT 1;
 IF v_run IS NULL THEN RAISE EXCEPTION 'retrieval runs were not persisted'; END IF;
 PERFORM set_config('test.knowledge_run_id',v_run::text,true);
 SELECT id INTO v_grant FROM knowledge.document_chunks WHERE document_id=v_new.document_id ORDER BY chunk_index LIMIT 1;
 PERFORM set_config('test.knowledge_chunk_id',v_grant::text,true);
 SELECT id INTO v_grant FROM knowledge.document_versions WHERE id=v_new.document_version_id;
 PERFORM set_config('test.knowledge_version_id',v_grant::text,true);

 IF has_table_privilege('gpneuro_api_login','knowledge.documents','INSERT')
  OR has_table_privilege('gpneuro_api_login','knowledge.documents','UPDATE')
  OR has_table_privilege('gpneuro_api_login','knowledge.documents','DELETE')
  OR has_table_privilege('gpneuro_api_login','knowledge.documents','TRUNCATE') THEN
  RAISE EXCEPTION 'runtime role has direct knowledge DML/TRUNCATE';
 END IF;
 IF NOT has_function_privilege('gpneuro_api_login','knowledge.search_chunks(text,uuid,uuid,integer)','EXECUTE') THEN
  RAISE EXCEPTION 'knowledge search API execute grant missing';
 END IF;
END
$knowledge_owner$;

RESET ROLE;
REVOKE gpneuro_api_login FROM postgres;

DO $immutable$
BEGIN
 BEGIN
  UPDATE knowledge.document_versions SET body='tampered' WHERE id=current_setting('test.knowledge_version_id')::uuid;
  RAISE EXCEPTION 'document version unexpectedly mutable';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
 END;
 BEGIN
  DELETE FROM knowledge.document_chunks WHERE id=current_setting('test.knowledge_chunk_id')::uuid;
  RAISE EXCEPTION 'document chunk unexpectedly deletable';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
 END;
 BEGIN
  UPDATE knowledge.retrieval_runs SET result_count=0 WHERE id=current_setting('test.knowledge_run_id')::uuid;
  RAISE EXCEPTION 'retrieval run unexpectedly mutable';
 EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
 END;
END
$immutable$;

ROLLBACK;
