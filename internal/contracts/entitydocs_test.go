package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/entitydocs"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

var entityDocs = entitydocs.Options{
	Units:   []entitydocs.Unit{{Name: "idp", Schema: "migrations"}},
	OpenAPI: contracts.OpenAPIFile,
	Tables: map[string]entitydocs.Marking{
		"idp_adoption":                  entitydocs.Technical("One-row marker that environment client adoption has run"),
		"idp_seed":                      entitydocs.Technical("One-row marker that first-boot seed client creation has run"),
		"idp_signing_key":               entitydocs.Domain("getJwks", "getOpenIdConfiguration", "issueToken"),
		"idp_service_client":            entitydocs.Domain("createServiceClient", "getServiceClient", "listServiceClients", "rotateServiceClientSecret", "replaceServiceClientPublicEndpoints", "replaceServiceClientProject", "deleteServiceClient", "collectServiceClients", "issueToken"),
		"idp_client":                    entitydocs.Domain("commissionClient", "listClients", "replaceClientGitRefs", "decommissionClient", "issueToken"),
		"idp_token":                     entitydocs.Domain("commissionToken", "listTokens", "replaceTokenGitRefs", "deleteToken", "introspectToken", "issueToken"),
		"idp_user":                      entitydocs.Domain("register", "login", "setPassword", "listUsers", "deleteUser", "listUserSubjects"),
		"idp_user_role":                 entitydocs.Domain("register", "login", "listUsers", "introspectSession"),
		"idp_register_token":            entitydocs.Domain("mintRegisterToken", "getRegisterToken", "listRegisterTokens", "revokeRegisterToken", "getRegisterOptions", "register", "getRegisterDevice", "listDeviceTokens", "mintDeviceToken", "revokeDeviceToken", "connectDevice"),
		"idp_download_signing_key":      entitydocs.Technical("One-row seed of the key that signs the download keys of the register tokens"),
		"idp_nodes_have_devices":        entitydocs.Technical("One-row marker that the service of the nodes has answered for devices once"),
		"idp_ended_peer":                entitydocs.Technical("What the end of a device in qits-network-access still has to do at the nodes; a row goes when it is done"),
		"idp_webauthn_credential":       entitydocs.Domain("getRegisterOptions", "register", "getLoginOptions", "login", "listPasskeys", "deletePasskey"),
		"idp_session":                   entitydocs.Domain("login", "register", "resume", "logout", "introspectSession", "authorize"),
		"idp_device":                    entitydocs.Domain("login", "resume", "logout", "listRememberedDevices", "revokeRememberedDevice"),
		"idp_device_secret":             entitydocs.Domain("login", "resume", "logout"),
		"idp_authorization_code":        entitydocs.Domain("authorize", "issueToken"),
		"idp_workstation_refresh_token": entitydocs.Domain("issueToken", "listDevices", "revokeDevice", "listWorkstations", "revokeWorkstation"),
	},
}

func TestEntityDiagram(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckDiagrams(t, o)
}

func TestEntityExposure(t *testing.T) {
	o := entityDocs
	o.DSN = pgtest.DSN(t)
	entitydocs.CheckExposure(t, o)
}
