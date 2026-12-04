package poste

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/maxb1906/jalon/internal/model"
	"github.com/maxb1906/socle/v2/winutil"
)

const wlanEN = `
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : 1234
    Physical address       : aa:bb:cc:dd:ee:ff
    State                  : connected
    SSID                   : Bureau
    AP BSSID               : 11:22:33:44:55:66
    Band                   : 2.4 GHz
    Channel                : 6
    Network type           : Infrastructure
    Radio type             : 802.11n
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Connection mode        : Auto Connect
    Receive rate (Mbps)    : 72.2
    Transmit rate (Mbps)   : 65
    Signal                 : 42%
    Rssi                   : -71
    Profile                : Bureau
`

const wlanFR = `
Il existe 1 interface sur le système :

    Nom                    : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    État                   : connecté
    SSID                   : Maison
    BSSID                  : AA:BB:CC:00:11:22
    Type de radio          : 802.11ax
    Authentification       : WPA3-Personnel
    Canal                  : 36
    Vitesse de réception (Mbits/s) : 1201
    Vitesse de transmission (Mbits/s) : 960,5
    Signal                 : 25%
`

const driversFR = `
Nom de l'interface : Wi-Fi

    Pilote                    : Intel(R) Wi-Fi 6 AX201 160MHz
    Fournisseur               : Intel Corporation
    Version                   : 22.200.0.6
    Date                      : 15/03/2020
    Types de radios pris en charge : 802.11b 802.11g 802.11n 802.11a 802.11ac 802.11ax
`

func TestParseWlan(t *testing.T) {
	en := ParseWlanInterfaces(wlanEN)
	if len(en) != 1 || !en[0].Connected || en[0].SSID != "Bureau" || en[0].Signal != 42 || en[0].RSSI != -71 || en[0].Channel != 6 || en[0].Band != "2.4 GHz" || en[0].RxMbps != 72.2 || en[0].BSSID != "11:22:33:44:55:66" {
		t.Fatalf("%+v", en)
	}
	fr := ParseWlanInterfaces(wlanFR)
	if len(fr) != 1 || !fr[0].Connected || fr[0].Band != "5 GHz" || fr[0].TxMbps != 960.5 || fr[0].Signal != 25 || fr[0].Auth != "WPA3-Personnel" {
		t.Fatalf("%+v", fr)
	}
	if d := ParseWlanInterfaces("    Name : Wi-Fi\n    State : disconnected\n"); d[0].Connected {
		t.Fatal("déconnecté")
	}
	if d := ParseWlanInterfaces("    Nom : Wi-Fi\n    État : déconnecté\n"); d[0].Connected {
		t.Fatal("déconnecté FR")
	}
	d := ParseWlanDrivers(driversFR)
	if d.Version != "22.200.0.6" || d.WiFiGen != 6 || d.Date != "15/03/2020" {
		t.Fatalf("%+v", d)
	}
}

const routes = `
Publier  Type      Mét  Préfixe                    Idx  Passerelle/Interface
-------  --------  ---  ------------------------  ---  ------------------------
Non      Manuel    25   0.0.0.0/0                  12  192.168.1.1
Non      Manuel    1    0.0.0.0/0                  30  10.8.0.1
Non      Système   256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1
`

const subifs = `
   MTU  MediaSenseState   Octets entrants  Octets sortants  Interface
------  ---------------  ---------  ---------  -------------
4294967295                1          0          12345  Loopback Pseudo-Interface 1
  1500                1  123456789   98765432  Wi-Fi
  1280                1     123456      65432  VPN Entreprise
`

func TestParseRoutesSubifs(t *testing.T) {
	rs := ParseDefaultRoutes(routes)
	if len(rs) != 2 || rs[1].Metric != 1 || rs[1].Index != 30 || rs[0].Via != "192.168.1.1" {
		t.Fatalf("%+v", rs)
	}
	ss := ParseSubinterfaces(subifs)
	if len(ss) != 2 || ss[1].MTU != 1280 || ss[1].Name != "VPN Entreprise" {
		t.Fatalf("%+v", ss)
	}
	ls := ParseLanInterfaces("    Name : Ethernet\n    State : Authentication failed\n")
	if len(ls) != 1 || !ls[0].Fail {
		t.Fatalf("%+v", ls)
	}
}

func TestCollectAnalyze(t *testing.T) {
	r := winutil.NewMemRegistry()
	set := func(k, n, v string) { _ = r.Set(winutil.HKLM, k, winutil.SZ(n, v)) }
	set(netClass+`\0001`, "NetCfgInstanceId", "{A}")
	set(netClass+`\0001`, "DriverDesc", "Fortinet SSL VPN Virtual Ethernet Adapter")
	set(netConn+`\{A}\Connection`, "Name", "VPN Entreprise")
	set(netClass+`\0002`, "NetCfgInstanceId", "{B}")
	set(netClass+`\0002`, "DriverDesc", "Intel(R) Wi-Fi 6 AX201 160MHz")
	set(netConn+`\{B}\Connection`, "Name", "Wi-Fi")
	_ = r.Set(winutil.HKLM, `SYSTEM\CurrentControlSet\Services\dot3svc`, winutil.DWORD("Start", 3))
	now := time.Now()
	var evs []winutil.Event
	for i := range 12 {
		evs = append(evs, winutil.Event{Channel: "Microsoft-Windows-WLAN-AutoConfig/Operational", ID: 8003, Time: now.Add(-time.Duration(i) * time.Hour)})
	}
	evs = append(evs, winutil.Event{Channel: "Microsoft-Windows-Wired-AutoConfig/Operational", ID: 15514, Time: now})
	run := &winutil.FakeRunner{Outputs: map[string]winutil.CmdOutput{
		"netsh.exe wlan show interfaces":              {Stdout: []byte(wlanEN)},
		"netsh.exe wlan show drivers":                 {Stdout: []byte(driversFR)},
		"netsh.exe interface ipv4 show route":         {Stdout: []byte(routes)},
		"netsh.exe interface ipv4 show subinterfaces": {Stdout: []byte(subifs)},
		"netsh.exe lan show interfaces":               {Stdout: []byte("    Name : Ethernet\n    State : Authentication failed\n")},
	}}
	ifs := func() ([]net.Interface, error) {
		return []net.Interface{{Index: 30, Name: "VPN Entreprise", Flags: net.FlagUp, MTU: 1400}, {Index: 12, Name: "Wi-Fi", Flags: net.FlagUp, MTU: 1500}}, nil
	}
	s := Collect(context.Background(), Env{Run: run, Reg: r, Events: &winutil.FakeEvents{Events: evs}, Interfaces: ifs, Now: now, Days: 7})
	if len(s.Adapters) != 2 || s.Adapters[0].VPN != "Fortinet" || s.Adapters[0].MTU != 1280 || s.FullTunnel == nil || !*s.FullTunnel {
		t.Fatalf("%+v %v", s.Adapters, s.FullTunnel)
	}
	if s.Disconnects != 12 || s.WiredFails != 1 || len(s.Lan) != 1 {
		t.Fatalf("%+v", s)
	}
	got := map[string]model.Status{}
	for _, f := range Analyze(s) {
		got[f.Rule] = f.Severity
	}
	for k, v := range map[string]model.Status{"wifi_signal": model.Warn, "wifi_24ghz": model.Info, "wifi_driver_old": model.Warn, "wifi_disconnects": model.Warn,
		"vpn_mtu": model.Info, "vpn_tunnel": model.Info, "dot1x_fail": model.Fail, "dot1x_events": model.Warn} {
		if got[k] != v {
			t.Errorf("%s : %v (attendu %v)", k, got[k], v)
		}
	}
}
