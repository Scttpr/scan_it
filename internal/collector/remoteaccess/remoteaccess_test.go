package remoteaccess

import (
	"os"
	"path/filepath"
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func TestAnnotate(t *testing.T) {
	tab := Default()
	tcp, udp := scanitv1.Transport_TRANSPORT_TCP, scanitv1.Transport_TRANSPORT_UDP
	for _, c := range []struct {
		conv *scanitv1.ConversationSighting
		want string
	}{
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 5938}, "teamviewer"},
		{&scanitv1.ConversationSighting{Transport: udp, DstPort: 21116}, "rustdesk"},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 21117}, "rustdesk"},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 443, DstDomain: "router15.teamviewer.com"}, "teamviewer"},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 443, DstDomain: "m.talk2m.com"}, "ewon-talk2m"},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 443, DstDomain: "notteamviewer.com"}, ""},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 443, SrcProcess: "anydesk.EXE"}, "anydesk"},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 5938, SrcProcess: "AnyDesk.exe"}, "anydesk"}, // process wins
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 443}, ""},
		{&scanitv1.ConversationSighting{Transport: tcp, DstPort: 5938, RemoteAccessTool: "openvpn"}, "openvpn"},
	} {
		tab.Annotate(c.conv)
		if c.conv.GetRemoteAccessTool() != c.want {
			t.Errorf("%v: tool %q, want %q", c.conv, c.conv.GetRemoteAccessTool(), c.want)
		}
		if c.want != "" && c.want != "openvpn" && c.conv.GetClassHint() != scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY {
			t.Errorf("%v: class hint not set", c.conv)
		}
		if c.want != "" && c.want != "openvpn" && c.conv.GetRemoteAccessEvidence() == scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_UNSPECIFIED {
			t.Errorf("%v: evidence not set", c.conv)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "s.json")
	_ = os.WriteFile(good, []byte(`{"signatures":[{"tool":"acme-remote","ports":["tcp/7777"],"domain_suffixes":["remote.acme.example"],"processes":["AcmeRemote.exe"]}]}`), 0o600)
	tab, err := Load(good)
	if err != nil {
		t.Fatal(err)
	}
	if tab.ToolFor("acmeremote.exe") != "acme-remote" || tab.ToolFor("TeamViewer") != "teamviewer" || tab.DomainTool("x.remote.acme.example") != "acme-remote" {
		t.Error("extension not merged with the built-in table")
	}
	for _, bad := range []string{
		`{"signatures":[{"tool":"Bad Name"}]}`,
		`{"signatures":[{"tool":"x","ports":["tcp/1-65535"]}]}`,
		`{"signatures":[{"tool":"x","ports":["icmp/1"]}]}`,
		`{"signatures":[{"tool":"x","domain_suffixes":["com"]}]}`,
		`{"signatures":[{"tool":"x","extra":1}]}`,
		`not json`,
	} {
		p := filepath.Join(dir, "bad.json")
		_ = os.WriteFile(p, []byte(bad), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestEvidenceKinds(t *testing.T) {
	tab := Default()
	for _, c := range []struct {
		conv *scanitv1.ConversationSighting
		want scanitv1.RemoteAccessEvidence
	}{
		{&scanitv1.ConversationSighting{Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: 5938}, scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PORT},
		{&scanitv1.ConversationSighting{DstDomain: "a.anydesk.com"}, scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_DOMAIN},
		{&scanitv1.ConversationSighting{SrcProcess: "TeamViewer"}, scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_PROCESS},
	} {
		tab.Annotate(c.conv)
		if c.conv.GetRemoteAccessEvidence() != c.want {
			t.Errorf("%v: evidence %v, want %v", c.conv, c.conv.GetRemoteAccessEvidence(), c.want)
		}
	}
}
