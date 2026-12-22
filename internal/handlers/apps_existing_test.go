package handlers

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chicohaager/zfw/internal/apps"
	"github.com/chicohaager/zfw/internal/firewall"
	"github.com/chicohaager/zfw/internal/rules"
	"github.com/chicohaager/zfw/internal/system"
)

const lan5252 = "-s 192.0.2.0/24 -p tcp --dport 5252 -j ACCEPT"

// hostAppFixture: a host-network app (the store's Tailscale, web page on
// 5252) that was running long before ZFW; nothing applied yet.
func hostAppFixture(t *testing.T, fw *fakeFirewall) (*Server, rules.RuleSet) {
	t.Helper()
	s, rulesPath := newTestServer(t, fw)
	rs := rules.RuleSet{LAN: "192.0.2.0/24", HostIP: "192.0.2.1", DefaultPolicy: "deny", Rules: []rules.Rule{}}
	if err := rules.Save(rulesPath, rs); err != nil {
		t.Fatal(err)
	}
	started := s.clock().Add(-24 * time.Hour)
	s.appPorts = func(context.Context) ([]system.AppPort, error) {
		return []system.AppPort{{Container: "tailscale", Zone: "host", Proto: "tcp", Port: 5252, Started: started}}, nil
	}
	s.listening = func(context.Context) ([]system.Socket, error) {
		return []system.Socket{{Port: 5252, Bind: "*", Proc: "tailscale", Scope: "all"}}, nil
	}
	return s, rs
}

func syncApps(t *testing.T, s *Server) apps.File {
	t.Helper()
	if err := s.SyncApps(context.Background()); err != nil {
		t.Fatal(err)
	}
	return appsState(t, s)
}

// Fresh install: the daemon starts, the operator applies later. The app that
// worked before keeps working from the LAN, and ZFW asks.
func TestExistingHostAppAskedAfterFirstApply(t *testing.T) {
	s, rs := hostAppFixture(t, &fakeFirewall{})
	if f := syncApps(t, s); len(f.Entries) != 0 || f.HoldExisting {
		t.Fatalf("nothing applied: no question, no hold; got %+v", f)
	}
	markLive(t, s, rs, system.PublishedPorts{})
	f := syncApps(t, s)
	if len(f.Entries) != 1 || !f.Entries[0].Existing || f.Entries[0].Held {
		t.Fatalf("want one open question, got %+v", f.Entries)
	}
	if !strings.Contains(appsScriptOf(t, s), lan5252) {
		t.Errorf("LAN line missing:\n%s", appsScriptOf(t, s))
	}
}

// Update of a box whose firewall is on: asked, but closed until answered.
// Covers a state file from an older version, none with a live record, and
// none without a record (ZFW before v1.0.27) while the chains are up.
func TestExistingHostAppStaysClosedOnUpdate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		oldFile, rec bool
	}{{"state file v1", true, true}, {"live record only", false, true}, {"chains only", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			fw := &fakeFirewall{}
			if !tc.rec {
				fw.status = firewall.Status{Active: true}
			}
			s, rs := hostAppFixture(t, fw)
			if tc.oldFile {
				v1 := `{"v":1,"mode":"lan","baseline":"` + s.clock().UTC().Format(time.RFC3339) + `","entries":[]}`
				if err := os.WriteFile(s.appsStatePath(), []byte(v1), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.rec {
				syncApps(t, s) // first run, before the next apply writes a record
			}
			markLive(t, s, rs, system.PublishedPorts{})
			f := syncApps(t, s)
			if len(f.Entries) != 1 || !f.Entries[0].Held {
				t.Fatalf("want one held question, got %+v", f)
			}
			if strings.Contains(appsScriptOf(t, s), "5252") {
				t.Fatalf("the update opened a closed port:\n%s", appsScriptOf(t, s))
			}
			fw.status.Active = true
			row := exposureRow(t, s, 5252)
			if row.Reach != "blocked" || row.Pending != "app-decision" || row.App == nil || row.App.Open {
				t.Errorf("exposure row: %+v app=%+v", row, row.App)
			}
			decide(t, s, f.Entries[0].Key, "lan")
			if !strings.Contains(appsScriptOf(t, s), lan5252) {
				t.Errorf("answer LAN only did not open the port:\n%s", appsScriptOf(t, s))
			}
		})
	}
}
