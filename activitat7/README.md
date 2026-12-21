# Activitat 7 — Fonaments de Seguretat Web (Security Testing)
**Alumne:** Seiki Sarrias · **SUT:** OWASP Juice Shop v20.5.0 (Docker, localhost:3000)

Aquest paquet conté tots els lliurables de l'enunciat (§14). Taula de correspondència:

| Lliurable (§14) | On és | Estat |
|---|---|---|
| Fitxers Nmap (ports.txt, versions.txt i altres) | `evidencies/01_nmap/` | ✅ ports.txt, versions.txt, enum.txt, sqli.txt, rutes_manuals.txt + RESUM.md |
| Captures o export de findings ZAP | `evidencies/02_zap/` | ✅ informe_zap.html + informe_zap.xml + figures Z01–Z04 + navegacio/ |
| Request RAW de SQLMap (sense secrets reals) | `evidencies/03_sqlmap/` | ✅ req_search.txt, req_login.txt (valors de prova) + log + PoC |
| Evidències SAST / Source Review amb agent | `evidencies/04_sast/` + `evidencies/05_agent/` | ✅ SonarQube (issues/measures) + sast_review.md |
| Taula de correlació SAST/ZAP/SCA/secrets/agent | Informe, apartat 10 (V01–V10) | ✅ |
| Surface mapping / auth / authz / API amb agent | `evidencies/05_agent/complementari.md` | ✅ |
| Informe final (PDF o Word) | `informe/Informe_Activitat7_Seiki.docx` (+ .pdf) | ✅ 12 apartats + annex, 8 figures |
| Remediació: commit/branca + evidència del re-test | `remediacio/` + `evidencies/07_retest/` | ✅ commit 36f5227, branca security/activitat7-remediacio |

## Notes metodològiques
- **Scope:** només el laboratori autoritzat (localhost:3000), lligat a 127.0.0.1. Cap sistema de tercers.
- **Canvi d'eina:** en lloc de Strix s'ha fet servir un **agent de Claude** per a la revisió agentic (§7–§8); declarat a l'informe.
- **Secrets:** els secrets de Juice Shop (clau RSA, HMAC) no es reprodueixen sencers; es referencien per ubicació (§10.2).
- **SonarQube:** instància dedicada a :9001 per no interferir amb altres projectes.
- **Finding principal:** SQL Injection a `/rest/products/search?q=` (UNION, SQLite) → corregida amb consulta parametritzada i re-testejada (SQLMap ja no injecta).
