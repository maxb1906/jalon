# Recette Jalon — ajouts des pistes (lot casse)

## Lien local (`jalon poste`, profil suite `poste`)
- [ ] Windows FR et EN : `netsh wlan show interfaces` reconnu (SSID, signal, canal, bande, débit) ; Windows NL : vérifier les libellés (`Naam`, `Status`, `Kanaal`, `Signaal`…) et compléter `parse.go` au besoin.
- [ ] Signal < 50 % (s'éloigner du point d'accès) → `wifi_signal` ; poste en 2,4 GHz avec carte Wi-Fi 5/6 → info ; pilote de plus de 3 ans → avertissement (format de date du pilote selon la langue).
- [ ] Déconnexions Wi-Fi provoquées (couper le point d'accès 10 fois) → `wifi_disconnects`.
- [ ] VPN FortiClient, Cisco Secure Client, GlobalProtect, WireGuard : carte reconnue ; tunnel complet vs fractionné cohérent avec `route print` ; MTU lu.
- [ ] Poste en 802.1X filaire (labo NPS) : échec d'authentification → `dot1x_fail` et événements 15514 ; vérifier aussi l'ID 15500 (signification à confirmer).
- [ ] `jalon suite run --profile poste` : result.json v2, aucune connexion réseau (moniteur de ressources).

## Débit LAN
- [ ] Poste A : `jalon peer` (le pare-feu Windows demande l'autorisation : accepter en privé seulement) ; poste B : `jalon throughput A` → envoi et réception cohérents (Gigabit ≈ 900 Mbit/s, Wi-Fi selon le lien).
- [ ] `jalon peer` s'arrête seul après 10 minutes sans mesure ; Ctrl+C arrête aussitôt.
- [ ] `jalon throughput hôte --seconds 60` refusé (30 s max).
