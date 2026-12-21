# §5 Nmap — resum i interpretació (2026-12-21)

Nmap 7.993 + Npcap 1.90, Windows 11. Target: `localhost` (127.0.0.1). Juice Shop 20.5.0 en Docker publicat només a `127.0.0.1:3000`.

## Fitxers
| Fitxer | Comanda | Resultat |
|---|---|---|
| `ports.txt` | `nmap -p- localhost -oN ports.txt` | 18 ports oberts/filtrats a l'equip; 3000/tcp és el SUT |
| `intent1_mode_privilegiat/versions.txt, enum.txt, sqli.txt` | comandes de l'enunciat tal qual | `ppp?`, NSE sense sortida: en mode privilegiat la connexió nsock a loopback falla (`Got nsock CONNECT response with status ERROR`) |
| `versions.txt` | `nmap --unprivileged -sV -p 3000 localhost` | servei no reconegut (`ppp?`) però la fingerprint mostra HTTP/1.1, capçaleres d'Express i `<title>OWASP Juice Shop</title>` |
| `intent2_sense_forcar_script/` | `--unprivileged --script http-enum / http-sql-injection` | scripts no executats: el portrule no considera el 3000 com a HTTP |
| `enum.txt` | `--unprivileged --script +http-enum` | sense resultats: *"All URIs return status 200"* (SPA amb catch-all) |
| `sqli.txt` | `--unprivileged --script +http-sql-injection` | `ERROR: Script execution failed`; 1 URL sospitosa, error intern del script (`build_injection_vector`) |
| `nse_debug.txt` / `nse_debug_stdout.txt` | les dues anteriors amb `-d` | justifica els dos resultats anteriors |
| `rutes_manuals.txt` | `curl` a rutes conegudes | complement manual (vegeu sota) |

Adaptacions respecte de l'enunciat: `--unprivileged` (problema de loopback a Windows) i prefix `+` als scripts (port no estàndard). Cap augment d'agressivitat.

## Attack surface
| Port | Servei | Versió / pista | Exposició | Prioritat d'investigació |
|---|---|---|---|---|
| 3000 | HTTP (Node.js/Express, Angular SPA) | fingerprint: `X-Recruiting: /#/jobs`, `Access-Control-Allow-Origin: *`, OPTIONS permet `PUT,PATCH,DELETE`; `/rest/admin/application-version` → 20.5.0 sense autenticació | només loopback | **Alta**: és el SUT, únic port dins l'scope |
| 135, 137, 445, 5040, 7680, 49664–49672 | Serveis de Windows (RPC, SMB, CDP, Delivery Optimization) | — | equip de l'alumne | Fora d'scope: no s'investiguen |
| 9000 | SonarQube (Docker, altra pràctica) | — | equip de l'alumne | Fora d'scope (es pot fer servir com a eina SAST, no com a target) |
| 9010, 9180, 28385, 28390, 45654 | Desconeguts (aplicacions locals de l'usuari) | — | equip de l'alumne | Fora d'scope: no s'investiguen |

## Pistes de rutes (curl), no vulnerabilitats confirmades
- `/ruta-que-no-existeix-xyz` → 200 (mateix HTML que `/`): confirma el catch-all que invalida `http-enum`.
- `/robots.txt` → `Disallow: /ftp`; `/ftp` → 200 amb llistat de directori → **pista** d'exposició de fitxers (validar a ZAP/manual).
- `/metrics` → 200 (Prometheus) sense autenticació → **pista** d'information disclosure.
- `/rest/admin/application-configuration` → 200 sense autenticació (36 KB de configuració) → **pista**.
- `/api-docs` → 301 a `/api-docs/` (Swagger) → útil per a §9.4.
- `/api/Products` → 200 públic; `/api/Users` → 401 (control d'accés present en aquest endpoint).
- `/rest/products/search?q=` → paràmetre `q` candidat per a injecció (provar a ZAP → SQLMap).
