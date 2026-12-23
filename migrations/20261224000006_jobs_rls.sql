-- Row-level security for the job queue.
--
-- The queue worker is a cross-tenant system component that runs without a tenant context, so
-- unlike other tables a connection without `app.tenant_id` can see all rows. As soon as a tenant
-- context is set, only the rows of that tenant are visible and writable. The queue is not
-- reachable through the API, and payloads hold only resource IDs.

ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON jobs
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY worker_access ON jobs
    USING (NULLIF(current_setting('app.tenant_id', true), '') IS NULL)
    WITH CHECK (NULLIF(current_setting('app.tenant_id', true), '') IS NULL);
