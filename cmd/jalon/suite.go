package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/jalon/internal/config"
	"github.com/maxb1906/jalon/internal/engine"
	"github.com/maxb1906/jalon/internal/history"
	"github.com/maxb1906/jalon/internal/i18n"
	"github.com/maxb1906/jalon/internal/model"
	"github.com/maxb1906/jalon/internal/target"
)

// suiteTool implémente « jalon suite » : le contrat de la console Géomètre
// (contrat v2, github.com/maxb1906/socle/v2/suite). Aucune interface, aucune question.
type suiteTool struct{}

// defaultSuiteTargets : cible métier par défaut quand le profil n'en donne
// pas (la passerelle et les DNS sont toujours vérifiés par l'environnement).
var defaultSuiteTargets = []any{"https://www.microsoft.com"}

func (suiteTool) Manifest() suite.Manifest {
	return suite.Manifest{
		Tool: "jalon", Version: model.Version, Domain: "connectivite", Scope: suite.ScopeConnectivity,
		Profiles: []suite.Profile{{
			ID:        "rapide",
			Label:     suite.T3("Passerelle, DNS et cibles métier", "Gateway, DNS en bedrijfsdoelen", "Gateway, DNS and business targets"),
			Admin:     suite.AdminNo,
			Remote:    true,
			DurationS: 45,
			// cibles : liste (URL, hôte:port, smtp://…) ; trace : traceroute (plus long, admin pour ICMP).
			Params:    map[string]any{"cibles": defaultSuiteTargets, "trace": false, "timeout": "5s"},
			Footprint: suite.T3("Quelques connexions sortantes vers les cibles (DNS, TCP, TLS, HTTP) ; historique dans le dossier de données.", "Enkele uitgaande verbindingen naar de doelen (DNS, TCP, TLS, HTTP); geschiedenis in de gegevensmap.", "A few outgoing connections to the targets (DNS, TCP, TLS, HTTP); history in the data folder."),
		}, {
			ID:        "poste",
			Label:     suite.T3("Lien local : Wi-Fi, VPN, 802.1X", "Lokale verbinding: wifi, VPN, 802.1X", "Local link: Wi-Fi, VPN, 802.1X"),
			Admin:     suite.AdminNo,
			DurationS: 15,
			Footprint: suite.T3("Lecture seule : netsh wlan/lan/interface (affichage), registre des cartes réseau, journaux WLAN-AutoConfig et Wired-AutoConfig ; aucune connexion réseau.", "Alleen lezen: netsh wlan/lan/interface (weergave), register van netwerkkaarten, logboeken WLAN-AutoConfig en Wired-AutoConfig; geen netwerkverbinding.", "Read-only: netsh wlan/lan/interface (show), network adapter registry, WLAN-AutoConfig and Wired-AutoConfig logs; no network connection."),
		}},
		Outputs: []string{"html", "md", "json", "txt"},
	}
}

func suiteSeverity(s model.Status) suite.Severity {
	switch s {
	case model.Fail:
		return suite.SevHigh
	case model.Warn:
		return suite.SevMedium
	}
	return suite.SevInfo
}

func (suiteTool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	if req.Profile == "poste" {
		return suitePoste(ctx, req, em)
	}
	raws := req.ParamList("cibles")
	if len(raws) == 0 {
		for _, t := range defaultSuiteTargets {
			raws = append(raws, t.(string))
		}
	}
	var targets []model.Target
	for _, r := range raws {
		t, err := target.Parse(r, "")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r, err)
		}
		targets = append(targets, t)
	}
	cfg, _ := config.Load(req.Data)
	l, _ := i18n.Parse(req.ReportLang)
	opt := engine.DefaultOptions()
	opt.Lang = l
	opt.NoTrace = !req.ParamBool("trace", false)
	opt.Probe.Timeout = max(500*time.Millisecond, req.ParamDuration("timeout", 5*time.Second))
	if store, err := history.Open(config.HistoryDir(req.Data)); err == nil {
		opt.PostTarget = HistoryHook(store)
	} else {
		em.Warn("history: " + err.Error())
	}
	eng := engine.New(opt)
	var done atomic.Int32
	n := int32(len(targets))
	eng.Bus.Subscribe(func(e engine.Event) {
		switch e.Type {
		case engine.EvTargetStart:
			em.Phase("target", suite.T3("Cible "+e.Raw, "Doel "+e.Raw, "Target "+e.Raw))
		case engine.EvTargetDone:
			em.Progress(int(100 * done.Add(1) / (n + 1)))
		}
	})
	em.Phase("env", suite.T3("Environnement local, DNS, portail captif", "Lokale omgeving, DNS, captive portal", "Local environment, DNS, captive portal"))
	rep := eng.Run(ctx, targets)
	rep.ComputeExit()
	a := &app{cfg: cfg, cfgDir: req.Data}
	a.decorate(rep)
	if _, err := writeReports(rep, []string{"html", "md", "json", "ticket"}, req.Out, ""); err != nil {
		return nil, err
	}
	return suiteResult(rep, req, em), nil
}

func suiteResult(rep *model.Report, req *suite.Request, em *suite.Emitter) *suite.Result {
	res := &suite.Result{}
	if rep.Env != nil {
		res.Host.Name, res.Host.OS = rep.Env.Hostname, rep.Env.OS
	}
	ref := ""
	if m, _ := filepath.Glob(filepath.Join(req.Out, "jalon-*.html")); len(m) > 0 {
		ref = filepath.Base(m[0])
	}
	add := func(id string, sev suite.Severity, title, hint suite.Text, params map[string]string) {
		f := suite.Finding{ID: id, Severity: sev, Title: title, Hint: hint, Params: params, Ref: ref}
		res.Counts.Add(sev)
		res.Findings = append(res.Findings, f)
		em.Finding(f)
	}
	both := func(m i18n.Msg) suite.Text { return suite.T3(m.In(i18n.FR), m.In(i18n.NL), m.In(i18n.EN)) }
	// Environnement et vérifications globales.
	type global struct {
		id string
		b  *model.Base
	}
	var globals []global
	if rep.Env != nil {
		globals = append(globals, global{"JAL-ENV", &rep.Env.Base})
	}
	if rep.DNSGlobal != nil {
		globals = append(globals, global{"JAL-DNS", &rep.DNSGlobal.Base})
	}
	if rep.Captive != nil {
		globals = append(globals, global{"JAL-CAPTIVE", &rep.Captive.Base})
	}
	worst := []model.Status{rep.Status}
	for _, g := range globals {
		if g.b.Status == model.Warn || g.b.Status == model.Fail {
			add(g.id, suiteSeverity(g.b.Status), both(g.b.Summary), suite.Text{}, nil)
			worst = append(worst, g.b.Status)
		}
	}
	var fr, nl, en []string
	for _, t := range rep.Targets {
		if t == nil {
			continue
		}
		fr = append(fr, t.Target.Raw+" : "+t.Verdict.Headline.In(i18n.FR))
		nl = append(nl, t.Target.Raw+": "+t.Verdict.Headline.In(i18n.NL))
		en = append(en, t.Target.Raw+": "+t.Verdict.Headline.In(i18n.EN))
		for _, f := range t.Verdict.Findings {
			if f.Severity != model.Warn && f.Severity != model.Fail {
				continue
			}
			title := both(f.Msg)
			title.FR, title.NL, title.EN = t.Target.Raw+" — "+title.FR, t.Target.Raw+" — "+title.NL, t.Target.Raw+" — "+title.EN
			add("JAL-"+strings.ToUpper(strings.ReplaceAll(f.Rule, "_", "-")), suiteSeverity(f.Severity), title, both(f.Advice),
				map[string]string{"target": t.Target.Raw, "layer": f.Layer})
		}
	}
	if len(fr) > 5 {
		fr = append(fr[:4], fmt.Sprintf("… et %d autre(s) cible(s)", len(fr)-4))
		nl = append(nl[:4], fmt.Sprintf("… en %d ander(e) doel(en)", len(nl)-4))
		en = append(en[:4], fmt.Sprintf("… and %d more target(s)", len(en)-4))
	}
	res.Summary = suite.T3(strings.Join(fr, "\n"), strings.Join(nl, "\n"), strings.Join(en, "\n"))
	switch model.Worst(worst...) {
	case model.Fail:
		res.Status = suite.StatusFail
	case model.Warn:
		res.Status = suite.StatusWarn
	default:
		res.Status = suite.StatusOK
	}
	return res
}

// runSuite aiguille « jalon suite … » avant toute interface.
func runSuite(args []string) int {
	return suite.Main(args, suiteTool{}, os.Stdout, os.Stderr)
}
