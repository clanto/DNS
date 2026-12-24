# Phishing di marchi italiani da Certificate Transparency

> Generato da `scripts/ct_phishing_it.py` (config `domains/ct_marchi.toml`): **non modificare a mano**.

**Fase di osservazione**: i candidati non sono in nessuna blocklist pubblicata. Servono a misurare i falsi positivi prima di promuovere la lista a `block-phishing-it`.

Giro del 2026-12-24: fonte crt.sh, soglia 60, finestra 7 giorni, scadenza 7 giorni.

## Statistiche del giro

| Voce | Valore |
|---|---|
| prefissi interrogati | 20 di 81 |
| errori della fonte | 18 |
| certificati letti | 305 |
| certificati nella finestra | 0 |
| nomi distinti analizzati | 0 |
| scartati: nessun marchio | 0 |
| scartati: dominio ufficiale | 0 |
| scartati: già nelle nostre liste | 0 |
| scartati: piattaforma PSL | 0 |
| scartati: allowlist o servizio protetto | 0 |
| scartati: esclusione di cura | 0 |
| scartati: marchio globale senza segnale italiano | 0 |
| scartati: sotto soglia | 0 |
| scartati: non è un nome a dominio | 0 |
| non risolvono (in questo giro) | 0 |
| durata (secondi) | 899 |
| candidati pubblicabili (sopra soglia e vivi) | 6 |
| voci nello stato | 36 |
| uscite per scadenza | 0 |

## Candidati sopra soglia

| Dominio | Marchio | Punteggio | Motivi | Primo avvistamento | Ultima risposta DNS |
|---|---|---|---|---|---|
| appioschicken.online | pagoPA / app IO | 70 | marchio pagoPA / app IO nel dominio; TLD .online; wildcard; certificato DV gratuito | 2026-10-12 | 2026-12-24 |
| satispaybenefits.info | Satispay | 70 | marchio Satispay nel dominio; TLD .info; certificato recente; wildcard | 2026-10-14 | 2026-12-24 |
| appiospg88ios.vip | pagoPA / app IO | 65 | marchio pagoPA / app IO nel dominio; TLD .vip; wildcard | 2026-10-12 | 2026-12-24 |
| webank.online | Banco BPM / Webank | 65 | marchio Banco BPM / Webank nel dominio; TLD .online; certificato recente | 2026-10-16 | 2026-12-24 |
| buddybanks.xyz | UniCredit | 60 | marchio UniCredit nel dominio; TLD .xyz | 2026-10-19 | 2026-12-24 |
| unicreditbank.shop | UniCredit | 60 | marchio UniCredit nel dominio; TLD .shop | 2026-10-16 | 2026-12-24 |

Voci sotto soglia nello stato: 30 (non elencate: servono solo a misurare la soglia).

## Errori della fonte

- enel-%: HTTP Error 502: Bad Gateway
- enelenergia%: HTTP Error 502: Bad Gateway
- enelx%: HTTP Error 404: Not Found
- amazon-it%: HTTP Error 502: Bad Gateway
- amazonit%: HTTP Error 502: Bad Gateway
- amazon-italia%: HTTP Error 502: Bad Gateway
- brt-%: HTTP Error 502: Bad Gateway
- mybrt%: HTTP Error 502: Bad Gateway
- glsitaly%: HTTP Error 502: Bad Gateway
- sda-%: HTTP Error 502: Bad Gateway
- sdaexpress%: HTTP Error 502: Bad Gateway
- telepass%: HTTP Error 404: Not Found
- autostrade%: HTTP Error 502: Bad Gateway
- trenitalia%: HTTP Error 502: Bad Gateway
- lefrecce%: HTTP Error 502: Bad Gateway
- italotreno%: HTTP Error 502: Bad Gateway
- portaleargo%: HTTP Error 502: Bad Gateway
- argofamiglia%: HTTP Error 502: Bad Gateway
