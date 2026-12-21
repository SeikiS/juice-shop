# §8.1 Baseline SAST — SonarQube (instància A7, :9001)

SonarQube Community 26.11, projecte `juice-shop-a7`. Anàlisi del codi font del fork (branca activitat7-base = commit 2ce4a9b), només fonts (app.ts, server.ts, lib, models, routes, data, frontend/src), exclosos node_modules, build i tests.

Mètriques: 35.582 línies analitzades · **56 vulnerabilitats** · 62 bugs · 46 code smells.

## 5 findings seleccionats per a la revisió agentic (§8.2)

| ID | Regla Sonar | Sev. | Fitxer:línia | Descripció |
|----|-------------|------|--------------|------------|
| F01 | typescript:S4790 | CRITICAL | lib/insecurity.ts:41 | Algorisme de hash feble (MD5) en context sensible — `hash()` usat per a contrasenyes |
| F02 | secrets:S6706 | BLOCKER | lib/insecurity.ts:21 | Clau privada RSA codificada al codi — s'usa per signar els JWT (`authorize()`) |
| F03 | typescript:S6437 | BLOCKER | lib/insecurity.ts:42 | Secret HMAC codificat al codi (`'<REDACTAT — secret no reproduït (§10.2)>'`) |
| F04 | typescript:S2245 | MAJOR | lib/insecurity.ts:53 | PRNG no segur (`Math.random()`) per a un secret JWT (`denyAll()`) |
| F05 | typescript:S1523 | CRITICAL | lib/xml.ts:38 | Injecció/execució dinàmica de codi |

Correlació: F01–F04 són al mòdul de seguretat `lib/insecurity.ts`. La clau RSA fixa (F02) + MD5 per a contrasenyes (F01) encadenen amb la SQL Injection (§7): qui extreu la taula Users obté hashos MD5 trencables, i la clau privada pública al repositori permet forjar un JWT d'administrador. Això és el que convertirà un finding "de codi" en impacte real.

Evidències: `sonar_issues.json`, `sonar_measures.json` (API de SonarQube).
Nota: `sonar_hotspots.json` no s'ha pogut baixar (l'endpoint /api/hotspots/search de Sonar 26 demana un paràmetre diferent); no afecta la baseline, que surt dels issues de tipus VULNERABILITY.
