package main

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/maxb1906/socle/v2/winutil"

	"github.com/maxb1906/jalon/internal/debit"
	"github.com/maxb1906/jalon/internal/i18n"
	"github.com/maxb1906/jalon/internal/poste"
)

func TestPosteLines(t *testing.T) {
	s := &poste.State{Wifi: []poste.WlanIf{{SSID: "Bureau", Connected: true, Signal: 40, Channel: 6, Band: "2.4 GHz"}},
		Adapters: []poste.Adapter{{Name: "VPN", VPN: "Fortinet", Up: true}}}
	for _, l := range []i18n.Lang{i18n.FR, i18n.NL, i18n.EN} {
		lines := strings.Join(posteLines(s, poste.Analyze(s), l), "\n")
		if !strings.Contains(lines, "Bureau") || !strings.Contains(lines, "Fortinet") || strings.Contains(lines, "poste.") {
			t.Fatalf("%s : %s", l, lines)
		}
	}
}

func TestPosteCommand(t *testing.T) {
	old := posteEnv
	defer func() { posteEnv = old }()
	posteEnv = func() poste.Env {
		return poste.Env{Run: &winutil.FakeRunner{Outputs: map[string]winutil.CmdOutput{"netsh.exe wlan show interfaces": {Stdout: []byte("    Name : Wi-Fi\n    State : connected\n    SSID : X\n    Signal : 20%\n")}}}, Now: time.Now()}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--lang", "en", "poste"}, false, &out, &errb); code != 0 || !strings.Contains(out.String(), "Weak Wi-Fi signal") {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
}

func TestThroughputCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"throughput"}, false, &out, &errb); code != exitUsage {
		t.Fatal(code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrc := make(chan net.Addr, 1)
	go func() { _ = debit.Peer(ctx, "127.0.0.1:0", func(a net.Addr) { addrc <- a }) }()
	addr := (<-addrc).String()
	if code := run([]string{"--lang", "fr", "throughput", addr, "--streams", "2", "--seconds", "1"}, false, &out, &errb); code != 0 || !strings.Contains(out.String(), "Débit vers") {
		t.Fatalf("%d %s %s", code, out.String(), errb.String())
	}
}
