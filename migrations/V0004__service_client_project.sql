-- qits-5401: the project that the service of a service client belongs to, by its
-- slug. NULL: it is not known, and its token has no service_project claim.
--
-- Only a nullable column: a task of the release before this one runs beside
-- the new one during a deployment, and again after a rollback.

ALTER TABLE idp_service_client
    ADD COLUMN service_project varchar(40) NULL;
