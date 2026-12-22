package api

import (
	"testing"

	"qits.wohlben.eu/qits-network-access-goservice/internal/domain"
)

func TestThePeersAreListedByWhoKeepsTheirConfigCurrent(t *testing.T) {
	routed := "10.231.0.0/16"
	edge := &domain.PrivateEdge{RoutedCIDRs: &routed}
	peer := func(name string, management domain.PeerManagement, served *string, status domain.PeerStatus) domain.Peer {
		return domain.Peer{Name: name, Management: management, ConfigRoutedCIDRs: served, Status: status}
	}
	lists := peerListsOf([]domain.Peer{
		peer("phone", domain.ManagementManual, nil, domain.StatusActive),
		peer("old", domain.ManagementManual, nil, domain.StatusRevoked),
		peer("laptop", domain.ManagementClient, nil, domain.StatusActive),
		peer("node-a", domain.ManagementPlatform, nil, domain.StatusActive),
		peer("node-b", domain.ManagementPlatform, &routed, domain.StatusActive),
	}, edge)
	if len(lists.Platform) != 2 || len(lists.CLI) != 1 || len(lists.Manual) != 2 {
		t.Fatalf("%+v", lists)
	}
	want := [][2]string{
		{"node-a", "not current: its runner updates it"},
		{"node-b", "current"},
		{"laptop", "not current: the qits client on that machine updates it (the CLI at its next up or status)"},
		{"phone", "not current: download it again"},
		{"old", ""},
	}
	if len(lists.Peers) != len(want) {
		t.Fatalf("%+v", lists.Peers)
	}
	for i, row := range lists.Peers {
		config := ""
		if row.Config != nil {
			config = *row.Config
		}
		if got := [2]string{row.Name, config}; got != want[i] {
			t.Errorf("row %d is %q, want %q", i, got, want[i])
		}
	}
	if empty := peerListsOf(nil, nil); empty.Platform == nil || empty.CLI == nil || empty.Manual == nil || empty.Peers == nil {
		t.Error("an empty list is null")
	}
}
