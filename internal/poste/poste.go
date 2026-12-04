package poste

import (
	"context"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/jalon/internal/i18n"
	"github.com/maxb1906/jalon/internal/model"
	"github.com/maxb1906/socle/v2/winutil"
)

// Env regroupe les accès au poste (faux dans les tests).
type Env struct {
	Run        winutil.Runner
	Events     winutil.EventSource
	Reg        winutil.Registry
	Interfaces func() ([]net.Interface, error)
	Now        time.Time
	Days       int
}

// Adapter est une carte réseau (registre de la classe Net).
type Adapter struct {
	Name  string `json:"name"`
	Desc  string `json:"description"`
	Index int    `json:"if_index,omitempty"`
	Up    bool   `json:"up"`
	VPN   string `json:"vpn,omitempty"` // éditeur reconnu
	MTU   int    `json:"mtu,omitempty"`
}

// State est le relevé du lien local.
type State struct {
	Wifi         []WlanIf          `json:"wifi,omitempty"`
	Driver       *WlanDriver       `json:"wifi_driver,omitempty"`
	Disconnects  int               `json:"wifi_disconnects"`
	ConnFailures int               `json:"wifi_failures"`
	Adapters     []Adapter         `json:"adapters,omitempty"`
	Routes       []Route           `json:"default_routes,omitempty"`
	FullTunnel   *bool             `json:"full_tunnel,omitempty"`
	Dot3Start    int               `json:"dot3svc_start"`
	Lan          []LanState        `json:"lan_8021x,omitempty"`
	WiredFails   int               `json:"wired_auth_failures"`
	Errors       map[string]string `json:"errors,omitempty"`
}

var vpnVendors = regexp.MustCompile(`(?i)(Fortinet|FortiClient|AnyConnect|Cisco Secure|PANGP|GlobalProtect|WireGuard|TAP-Windows|OpenVPN|Juniper|Pulse Secure|Ivanti|Zscaler|NordLynx|Tailscale|Check Point|SonicWall|WatchGuard)`)

const netClass = `SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`
const netConn = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`

// Adapters lit les cartes réseau (description, nom de connexion) et les relie aux interfaces actives.
func Adapters(r winutil.Registry, ifs []net.Interface) []Adapter {
	byName := map[string]net.Interface{}
	for _, i := range ifs {
		byName[strings.ToLower(i.Name)] = i
	}
	keys, _ := r.Subkeys(winutil.HKLM, netClass)
	var out []Adapter
	for _, k := range keys {
		p := netClass + `\` + k
		guid, _ := winutil.GetString(r, winutil.HKLM, p, "NetCfgInstanceId")
		desc, _ := winutil.GetString(r, winutil.HKLM, p, "DriverDesc")
		if guid == "" || desc == "" {
			continue
		}
		name, _ := winutil.GetString(r, winutil.HKLM, netConn+`\`+guid+`\Connection`, "Name")
		a := Adapter{Name: name, Desc: desc}
		if m := vpnVendors.FindString(desc); m != "" {
			a.VPN = m
		}
		if i, ok := byName[strings.ToLower(name)]; ok && name != "" {
			a.Index, a.Up, a.MTU = i.Index, i.Flags&net.FlagUp != 0, i.MTU
		}
		if a.VPN != "" || a.Up {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (e Env) out(ctx context.Context, name string, args ...string) (string, error) {
	o, err := e.Run.Run(ctx, 15*time.Second, name, args...)
	if err != nil {
		return "", err
	}
	return string(o.Stdout), nil
}

// Collect fait le relevé du lien local.
func Collect(ctx context.Context, env Env) *State {
	s := &State{Dot3Start: -1, Errors: map[string]string{}}
	if o, err := env.out(ctx, "netsh.exe", "wlan", "show", "interfaces"); err == nil {
		s.Wifi = ParseWlanInterfaces(o)
	} else {
		s.Errors["wlan"] = err.Error()
	}
	if len(s.Wifi) > 0 {
		if o, err := env.out(ctx, "netsh.exe", "wlan", "show", "drivers"); err == nil {
			d := ParseWlanDrivers(o)
			s.Driver = &d
		}
	}
	var ifs []net.Interface
	if env.Interfaces != nil {
		ifs, _ = env.Interfaces()
	}
	if env.Reg != nil {
		s.Adapters = Adapters(env.Reg, ifs)
		if n, ok := winutil.GetInt(env.Reg, winutil.HKLM, `SYSTEM\CurrentControlSet\Services\dot3svc`, "Start"); ok {
			s.Dot3Start = int(n)
		}
	}
	if o, err := env.out(ctx, "netsh.exe", "interface", "ipv4", "show", "route"); err == nil {
		s.Routes = ParseDefaultRoutes(o)
	}
	if o, err := env.out(ctx, "netsh.exe", "interface", "ipv4", "show", "subinterfaces"); err == nil {
		for _, si := range ParseSubinterfaces(o) {
			for i := range s.Adapters {
				if strings.EqualFold(s.Adapters[i].Name, si.Name) {
					s.Adapters[i].MTU = si.MTU
				}
			}
		}
	}
	s.FullTunnel = fullTunnel(s)
	if o, err := env.out(ctx, "netsh.exe", "lan", "show", "interfaces"); err == nil {
		s.Lan = ParseLanInterfaces(o)
	}
	if env.Events != nil {
		since := env.Now.AddDate(0, 0, -max(env.Days, 1))
		if evs, err := env.Events.Query(winutil.EventQuery{Channel: "Microsoft-Windows-WLAN-AutoConfig/Operational", IDs: []int{8002, 8003}, Since: since, Max: 1000}); err == nil {
			for _, e := range evs {
				if e.ID == 8003 {
					s.Disconnects++
				} else {
					s.ConnFailures++
				}
			}
		}
		if evs, err := env.Events.Query(winutil.EventQuery{Channel: "Microsoft-Windows-Wired-AutoConfig/Operational", IDs: []int{15500, 15514}, Since: since, Max: 500}); err == nil {
			s.WiredFails = len(evs)
		}
	}
	if len(s.Errors) == 0 {
		s.Errors = nil
	}
	return s
}

// fullTunnel : la route par défaut de plus faible métrique passe-t-elle par un VPN actif ?
func fullTunnel(s *State) *bool {
	vpnIdx := map[int]bool{}
	for _, a := range s.Adapters {
		if a.VPN != "" && a.Up && a.Index > 0 {
			vpnIdx[a.Index] = true
		}
	}
	if len(vpnIdx) == 0 || len(s.Routes) == 0 {
		return nil
	}
	best := s.Routes[0]
	for _, r := range s.Routes[1:] {
		if r.Metric < best.Metric {
			best = r
		}
	}
	b := vpnIdx[best.Index]
	return &b
}

// Seuils.
const (
	SignalWarn    = 50
	SignalProblem = 30
	DiscoWarn     = 10
	VPNMTUWarn    = 1300
)

// Analyze renvoie les constats (mêmes structures que les verdicts de Jalon).
func Analyze(s *State) []model.Finding {
	var fs []model.Finding
	add := func(rule string, sev model.Status, msg, adv i18n.Msg) {
		fs = append(fs, model.Finding{Rule: rule, Severity: sev, Layer: "poste", Msg: msg, Advice: adv})
	}
	for _, w := range s.Wifi {
		if !w.Connected {
			continue
		}
		switch {
		case w.Signal > 0 && w.Signal < SignalProblem:
			add("wifi_signal", model.Fail, i18n.M("poste.wifi_signal", w.SSID, w.Signal), i18n.M("poste.a.wifi_signal"))
		case w.Signal > 0 && w.Signal < SignalWarn:
			add("wifi_signal", model.Warn, i18n.M("poste.wifi_signal", w.SSID, w.Signal), i18n.M("poste.a.wifi_signal"))
		}
		if strings.HasPrefix(w.Band, "2") && s.Driver != nil && s.Driver.WiFiGen >= 5 {
			add("wifi_24ghz", model.Info, i18n.M("poste.wifi_24", w.SSID, w.Channel), i18n.M("poste.a.wifi_24"))
		}
		if strings.Contains(strings.ToUpper(w.Auth), "WEP") || strings.EqualFold(w.Auth, "Open") || strings.EqualFold(w.Auth, "Ouvrir") || strings.EqualFold(w.Auth, "Open systeem") {
			add("wifi_insecure", model.Warn, i18n.M("poste.wifi_open", w.SSID, w.Auth), i18n.M("poste.a.wifi_open"))
		}
	}
	if s.Driver != nil && s.Driver.Date != "" {
		if t, ok := parseDate(s.Driver.Date); ok && time.Since(t) > 3*365*24*time.Hour {
			add("wifi_driver_old", model.Warn, i18n.M("poste.wifi_driver", s.Driver.Name, s.Driver.Date), i18n.M("poste.a.wifi_driver"))
		}
	}
	if s.Disconnects >= DiscoWarn {
		add("wifi_disconnects", model.Warn, i18n.M("poste.wifi_disco", s.Disconnects), i18n.M("poste.a.wifi_disco"))
	}
	for _, a := range s.Adapters {
		if a.VPN != "" && a.Up && a.MTU > 0 && a.MTU < VPNMTUWarn {
			add("vpn_mtu", model.Info, i18n.M("poste.vpn_mtu", a.Name, a.MTU), i18n.M("poste.a.vpn_mtu"))
		}
	}
	if s.FullTunnel != nil {
		key := "poste.vpn_split"
		if *s.FullTunnel {
			key = "poste.vpn_full"
		}
		add("vpn_tunnel", model.Info, i18n.M(key), i18n.Msg{})
	}
	if s.Dot3Start == 4 && len(s.Lan) == 0 && s.WiredFails > 0 {
		add("dot1x_service", model.Warn, i18n.M("poste.dot3_disabled"), i18n.M("poste.a.dot3_disabled"))
	}
	for _, l := range s.Lan {
		if l.Fail {
			add("dot1x_fail", model.Fail, i18n.M("poste.dot1x_fail", l.Name, l.State), i18n.M("poste.a.dot1x_fail"))
		}
	}
	if s.WiredFails > 0 {
		add("dot1x_events", model.Warn, i18n.M("poste.dot1x_events", s.WiredFails), i18n.M("poste.a.dot1x_fail"))
	}
	return fs
}

var dateFormats = []string{"1/2/2006", "2/1/2006", "02/01/2006", "2-1-2006", "2006-01-02", "2.1.2006"}

func parseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, f := range dateFormats {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
