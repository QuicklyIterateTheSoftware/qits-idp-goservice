-- qits-5263: what the service of a service client may publish at the public
-- ingress, as the JSON of publicgrant.Grant.Encode (qits-integrations-golib).
-- NULL: nothing is stated, and its token has no public_endpoints claim.
--
-- Only a nullable column: a task of the release before this one runs beside
-- the new one during a deployment, and again after a rollback.

ALTER TABLE idp_service_client
    ADD COLUMN public_endpoints text NULL;
