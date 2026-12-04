// Package poste relève le lien local du poste : Wi-Fi (netsh wlan),
// VPN (adaptateurs, route par défaut, MTU) et 802.1X (dot3svc, journaux).
// Lecture seule. Les sorties de netsh sont localisées : les analyseurs
// reconnaissent les libellés français, anglais et néerlandais, et
// s'appuient autant que possible sur les nombres.
package poste

import (
	"bufio"
	"regexp"
	"strconv"
	"strings"
)

// WlanIf est une interface Wi-Fi (netsh wlan show interfaces).
type WlanIf struct {
	Name      string  `json:"name"`
	State     string  `json:"state"`
	Connected bool    `json:"connected"`
	SSID      string  `json:"ssid,omitempty"`
	BSSID     string  `json:"bssid,omitempty"`
	Radio     string  `json:"radio,omitempty"`
	Auth      string  `json:"auth,omitempty"`
	Band      string  `json:"band,omitempty"`
	Channel   int     `json:"channel,omitempty"`
	RxMbps    float64 `json:"rx_mbps,omitempty"`
	TxMbps    float64 `json:"tx_mbps,omitempty"`
	Signal    int     `json:"signal_pct,omitempty"`
	RSSI      int     `json:"rssi,omitempty"`
}

// WlanDriver est le pilote Wi-Fi (netsh wlan show drivers).
type WlanDriver struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Date    string `json:"date,omitempty"`
	Radios  string `json:"radios,omitempty"`
	WiFiGen int    `json:"wifi_gen,omitempty"` // 4, 5, 6, 7
}

// kv découpe « Libellé : valeur » ; renvoie le libellé normalisé (minuscules, sans espaces).
func kv(line string) (string, string, bool) {
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	k := strings.ToLower(strings.Join(strings.Fields(line[:i]), " "))
	return k, strings.TrimSpace(line[i+1:]), true
}

func is(k string, names ...string) bool {
	for _, n := range names {
		if k == n {
			return true
		}
	}
	return false
}

var num = regexp.MustCompile(`-?\d+(?:[.,]\d+)?`)

func firstNum(s string) float64 {
	m := num.FindString(s)
	f, _ := strconv.ParseFloat(strings.Replace(m, ",", ".", 1), 64)
	return f
}

// ParseWlanInterfaces lit la sortie de « netsh wlan show interfaces ».
func ParseWlanInterfaces(out string) []WlanIf {
	var res []WlanIf
	var cur *WlanIf
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := kv(sc.Text())
		if !ok {
			continue
		}
		switch {
		case is(k, "name", "nom", "naam"):
			res = append(res, WlanIf{Name: v})
			cur = &res[len(res)-1]
		case cur == nil:
		case is(k, "state", "état", "etat", "status"):
			cur.State = v
			lv := strings.ToLower(v)
			cur.Connected = (strings.HasPrefix(lv, "connect") || strings.HasPrefix(lv, "verbonden")) && !strings.Contains(lv, "dis") && !strings.Contains(lv, "déco")
		case k == "ssid":
			cur.SSID = v
		case is(k, "bssid", "ap bssid"):
			cur.BSSID = strings.ToLower(v)
		case is(k, "radio type", "type de radio", "radiotype"):
			cur.Radio = v
		case is(k, "authentication", "authentification", "verificatie"):
			cur.Auth = v
		case is(k, "band", "bande"):
			cur.Band = v
		case is(k, "channel", "canal", "kanaal"):
			cur.Channel = int(firstNum(v))
		case strings.HasPrefix(k, "receive rate") || strings.HasPrefix(k, "réception") || strings.HasPrefix(k, "vitesse de réception") || strings.HasPrefix(k, "ontvangstsnelheid"):
			cur.RxMbps = firstNum(v)
		case strings.HasPrefix(k, "transmit rate") || strings.HasPrefix(k, "transmission") || strings.HasPrefix(k, "vitesse de transmission") || strings.HasPrefix(k, "verzendsnelheid"):
			cur.TxMbps = firstNum(v)
		case is(k, "signal", "signaal"):
			cur.Signal = int(firstNum(v))
		case k == "rssi":
			cur.RSSI = int(firstNum(v))
		}
	}
	for i := range res {
		if res[i].Band == "" && res[i].Channel > 0 {
			res[i].Band = BandOf(res[i].Channel)
		}
	}
	return res
}

// BandOf déduit la bande du canal.
func BandOf(ch int) string {
	switch {
	case ch >= 1 && ch <= 14:
		return "2.4 GHz"
	case ch >= 32 && ch <= 177:
		return "5 GHz"
	}
	return ""
}

var wifiGen = []struct {
	std string
	gen int
}{{"802.11be", 7}, {"802.11ax", 6}, {"802.11ac", 5}, {"802.11n", 4}}

// ParseWlanDrivers lit la sortie de « netsh wlan show drivers ».
func ParseWlanDrivers(out string) WlanDriver {
	var d WlanDriver
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := kv(sc.Text())
		if !ok {
			continue
		}
		switch {
		case is(k, "driver", "pilote", "stuurprogramma") && d.Name == "":
			d.Name = v
		case k == "version" && d.Version == "":
			d.Version = v
		case k == "date" || k == "datum":
			d.Date = v
		case strings.Contains(k, "radio") && d.Radios == "":
			d.Radios = v
		}
	}
	for _, g := range wifiGen {
		if strings.Contains(d.Radios, g.std) {
			d.WiFiGen = g.gen
			break
		}
	}
	return d
}

// Route est une route par défaut (netsh interface ipv4 show route).
type Route struct {
	Metric int    `json:"metric"`
	Index  int    `json:"if_index"`
	Via    string `json:"via"`
}

var routeLine = regexp.MustCompile(`^\s*\S+\s+\S+\s+(\d+)\s+0\.0\.0\.0/0\s+(\d+)\s+(\S.*?)\s*$`)

// ParseDefaultRoutes extrait les routes 0.0.0.0/0 (colonnes : publier, type, métrique, préfixe, index, passerelle).
func ParseDefaultRoutes(out string) []Route {
	var rs []Route
	for _, l := range strings.Split(out, "\n") {
		if m := routeLine.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			met, _ := strconv.Atoi(m[1])
			idx, _ := strconv.Atoi(m[2])
			rs = append(rs, Route{Metric: met, Index: idx, Via: m[3]})
		}
	}
	return rs
}

// SubIf est une sous-interface IPv4 (MTU).
type SubIf struct {
	MTU  int    `json:"mtu"`
	Name string `json:"name"`
}

var subLine = regexp.MustCompile(`^\s*(\d{3,5})\s+\d+\s+\d+\s+\d+\s+(\S.*?)\s*$`)

// ParseSubinterfaces lit « netsh interface ipv4 show subinterfaces ».
func ParseSubinterfaces(out string) []SubIf {
	var s []SubIf
	for _, l := range strings.Split(out, "\n") {
		if m := subLine.FindStringSubmatch(strings.TrimRight(l, "\r")); m != nil {
			n, _ := strconv.Atoi(m[1])
			s = append(s, SubIf{MTU: n, Name: m[2]})
		}
	}
	return s
}

// LanState est l'état 802.1X d'une interface filaire (netsh lan show interfaces).
type LanState struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Fail  bool   `json:"failed"`
}

// ParseLanInterfaces lit « netsh lan show interfaces » (vide si dot3svc est arrêté).
func ParseLanInterfaces(out string) []LanState {
	var res []LanState
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := kv(sc.Text())
		if !ok {
			continue
		}
		switch {
		case is(k, "name", "nom", "naam"):
			res = append(res, LanState{Name: v})
		case len(res) > 0 && is(k, "state", "état", "etat", "status"):
			lv := strings.ToLower(v)
			res[len(res)-1].State = v
			res[len(res)-1].Fail = strings.Contains(lv, "fail") || strings.Contains(lv, "échec") || strings.Contains(lv, "echec") || strings.Contains(lv, "mislukt")
		}
	}
	return res
}
