-- Add covering indexes for composite FKs identified by the post-migration advisor.
CREATE INDEX memory_items_current_version_fk_idx
  ON memory.memory_items(tenant_id,id,current_version_id)
  WHERE current_version_id IS NOT NULL;

CREATE INDEX conversation_messages_conversation_scope_fk_idx
  ON tasks.conversation_messages(tenant_id,project_id,conversation_id);
