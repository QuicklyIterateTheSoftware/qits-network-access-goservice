package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/entitydocs"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
)

var entityDocs = entitydocs.Options{
	Units:   []entitydocs.Unit{{Name: "networkaccess", Schema: "migrations"}},
	OpenAPI: contracts.OpenAPIFile,
	Tables: map[string]entitydocs.Marking{
		"na_node": entitydocs.Domain(
			"getNodes", "getNode", "joinNode", "getNodeTunnelAnswer",
		),
		"na_peer": entitydocs.Domain(
			"getPeers", "getPeer", "createPeer", "claimPeer", "revokePeer",
			"getPeerConfig", "getPeerAppConfig", "getPeerTunnel",
			"getNodes", "getNode", "joinNode", "getNodeTunnelAnswer",
			"getEdgePeers", "enrollPeer", "handOverPeer",
		),
		"na_private_edge": entitydocs.Domain(
			"getPrivateEdge", "reportPrivateEdge", "deletePrivateEdge",
			"getPeers", "getPeer", "createPeer", "claimPeer", "revokePeer",
			"getPeerConfig", "getPeerAppConfig", "getPeerTunnel",
			"getNodes", "getNode", "joinNode", "getNodeTunnelAnswer",
			"enrollPeer", "handOverPeer",
		),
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
