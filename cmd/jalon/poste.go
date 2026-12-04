package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/socle/v2/winutil"

	"github.com/maxb1906/jalon/internal/debit"
	"github.com/maxb1906/jalon/internal/i18n"
	"github.com/maxb1906/jalon/internal/model"
	"github.com/maxb1906/jalon/internal/poste"
)

// posteEnv est remplaçable dans les tests.
var posteEnv = func() poste.Env {
	return poste.Env{Run: winutil.ExecRunner{}, Events: winutil.SystemEvents(), Reg: winutil.SystemRegistry(), Interfaces: net.Interfaces, Now: time.Now(), Days: 7}
}

// posteLines rend le relevé du lien local en lignes de texte.
func posteLines(s *poste.State, fs []model.Finding, l i18n.Lang) []string {
	out := []string{i18n.T(l, "poste.title")}
	for _, w := range s.Wifi {
		if w.Connected {
			out = append(out, "  "+i18n.T(l, "poste.wifi_line", w.SSID, w.Signal, w.Channel, w.Band, w.Radio, w.RxMbps))
		}
	}
	for _, a := range s.Adapters {
		if a.VPN != "" {
			st := i18n.T(l, "poste.down")
			if a.Up {
				st = i18n.T(l, "poste.up")
			}
			out = append(out, "  "+i18n.T(l, "poste.vpn_line", a.VPN, a.Name, st))
		}
	}
	if len(fs) == 0 {
		out = append(out, "  "+i18n.T(l, "poste.none"))
	}
	for _, f := range fs {
		line := fmt.Sprintf("  [%s] %s", f.Severity, f.Msg.In(l))
		if !f.Advice.IsZero() {
			line += "\n      → " + f.Advice.In(l)
		}
		out = append(out, line)
	}
	return out
}

func cmdPoste(a *app, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "jalon poste")
		return exitUsage
	}
	s := poste.Collect(context.Background(), posteEnv())
	for _, line := range posteLines(s, poste.Analyze(s), a.l) {
		fmt.Fprintln(stdout, line)
	}
	return 0
}

func interruptCtx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

func cmdPeer(a *app, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", debit.DefaultPort, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *port < 1 || *port > 65535 {
		fmt.Fprintln(stderr, i18n.T(a.l, "debit.usage"))
		return exitUsage
	}
	ctx, cancel := interruptCtx()
	defer cancel()
	err := debit.Peer(ctx, ":"+strconv.Itoa(*port), func(ad net.Addr) { fmt.Fprintln(stdout, i18n.T(a.l, "debit.listening", ad.String())) })
	if err != nil {
		fmt.Fprintln(stderr, i18n.T(a.l, "debit.error", err))
		return 1
	}
	return 0
}

func cmdThroughput(a *app, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("throughput", flag.ContinueOnError)
	fs.SetOutput(stderr)
	streams := fs.Int("streams", 4, "")
	secs := fs.Int("seconds", 10, "")
	pos, err := parseInterleaved(fs, args)
	if err != nil || len(pos) != 1 || pos[0] == "" {
		fmt.Fprintln(stderr, i18n.T(a.l, "debit.usage"))
		return exitUsage
	}
	addr := pos[0]
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(debit.DefaultPort))
	}
	ctx, cancel := interruptCtx()
	defer cancel()
	r, err := debit.Measure(ctx, addr, *streams, time.Duration(*secs)*time.Second)
	if err != nil {
		fmt.Fprintln(stderr, i18n.T(a.l, "debit.error", err))
		return 1
	}
	fmt.Fprintln(stdout, i18n.T(a.l, "debit.result", r.Target, r.Streams, *secs, fmt.Sprintf("%.0f", r.UpMbps), fmt.Sprintf("%.0f", r.DownMbps)))
	return 0
}

// suitePoste exécute le profil « poste » du mode suite.
func suitePoste(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	em.Phase("poste", suite.T3("Wi-Fi, VPN et 802.1X", "Wifi, VPN en 802.1X", "Wi-Fi, VPN and 802.1X"))
	s := poste.Collect(ctx, posteEnv())
	fs := poste.Analyze(s)
	res := &suite.Result{Status: suite.StatusOK}
	if b, err := json.Marshal(s); err == nil {
		res.Extra = b
	}
	both := func(m i18n.Msg) suite.Text { return suite.T3(m.In(i18n.FR), m.In(i18n.NL), m.In(i18n.EN)) }
	worst := []model.Status{model.OK}
	for _, f := range fs {
		sev := suiteSeverity(f.Severity)
		ff := suite.Finding{ID: "JAL-" + strings.ToUpper(strings.ReplaceAll(f.Rule, "_", "-")), Severity: sev, Title: both(f.Msg)}
		if !f.Advice.IsZero() {
			ff.Hint = both(f.Advice)
		}
		res.Counts.Add(sev)
		res.Findings = append(res.Findings, ff)
		em.Finding(ff)
		worst = append(worst, f.Severity)
	}
	var fr, nl, en []string
	for _, l := range []i18n.Lang{i18n.FR, i18n.NL, i18n.EN} {
		lines := posteLines(s, nil, l)
		if len(lines) > 1 {
			lines = lines[1:]
		}
		switch l {
		case i18n.FR:
			fr = lines
		case i18n.NL:
			nl = lines
		default:
			en = lines
		}
	}
	res.Summary = suite.T3(strings.TrimSpace(strings.Join(fr, "\n")), strings.TrimSpace(strings.Join(nl, "\n")), strings.TrimSpace(strings.Join(en, "\n")))
	switch model.Worst(worst...) {
	case model.Fail:
		res.Status = suite.StatusFail
	case model.Warn:
		res.Status = suite.StatusWarn
	}
	return res, nil
}
