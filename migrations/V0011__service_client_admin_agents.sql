-- qits-5597: whether the service of a service client may commission admin agents.
-- Its own token then has the role qits:admin-agent-commissioner. True for
-- qits-workspaces alone: the service sets it, when it starts and when the client
-- is created. No route writes it.
--
-- Only a column with a default: a task of the release before this one runs beside
-- the new one during a deployment, and again after a rollback.

SET LOCAL lock_timeout = '5s';

ALTER TABLE idp_service_client
    ADD COLUMN commissions_admin_agents boolean NOT NULL DEFAULT false;
