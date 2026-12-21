# Activitat 7 — Security Testing (OWASP Juice Shop)

Enunciat: `../Activitat7_Security_Testing.pdf` (i .docx). Lliurament: informe PDF/Word + evidències.
Target únic autoritzat: Juice Shop en Docker a `localhost:3000` + el seu repositori de codi (mateixa versió).

## Checklist de lliurables (§14) i apartats de l'informe (§13)

| # | Apartat / lliurable | Evidència prevista | Estat |
|---|---|---|---|
| L01 | §2 Scope i Rules of Engagement | taula scope a l'informe | ⬜ |
| L02 | §4 Mini threat model (≥4 assets, fronteres, 3 amenaces STRIDE → prova) | taula a l'informe | ⬜ |
| L03 | §5 Nmap: ports, versions, http-enum, http-sql-injection | `evidencies/01_nmap/ports.txt, versions.txt, enum.txt, sqli.txt` + taula attack surface (`RESUM.md`) | ✅ (falta captura N01 opcional) |
| L04 | §6 ZAP | `evidencies/02_zap/` informe HTML+XML, Z01-Z04 + navegacio/ | ✅ |
| L05 | §7 SQLMap: request RAW + PoC mínima | `evidencies/03_sqlmap/` req, log, poc_manual, S01, RESUM | ✅ |
| L06 | §8.1 Baseline SAST (SonarQube) 3–5 findings | `evidencies/04_sast/` (56 vuln., 5 triats, RESUM.md) | ✅ |
| L07 | §8.2–8.3 Revisió agentic (agent de Claude) dels findings SAST + comparació | `evidencies/05_agent/sast_review.md` | ✅ |
| L08 | §9 Agent: surface mapping, auth/sessió, autorització, API | `evidencies/05_agent/complementari.md` | ✅ |
| L09 | §10 SCA (2–3 findings) i secrets (sense exposar-los) | `evidencies/06_sca_secrets/RESUM.md` + npm_audit.json | ✅ |
| L10 | §11 Taula consolidada V01.. (confirmed / suspected / hardening) | informe | ⬜ |
| L11 | §12 Remediació en branca separada + re-test (eina + dinàmic) | commit 36f5227 branca security/activitat7-remediacio + `evidencies/07_retest/` | ✅ |
| L12 | §13 Informe final (12 apartats) + limitacions i risc residual | `informe/Informe_Activitat7_Seiki.docx` | ✅ 0 marcadors, 8 figures (falta exportar PDF) |

## Registre d'accions
(data — acció — resultat — evidència)

- 2026-12-21 — `docker pull bkimminich/juice-shop:latest` — versió 20.5.0, label revision `2ce4a9b` (master del 19/12/2026, 5 commits de CI després del tag v20.5.0) — `docker inspect`.
- 2026-12-21 — Fork `SeikiS/juice-shop`, clon a `C:/Users/catse/Activitat7-repos/juice-shop` (fora d'OneDrive), branca `activitat7-base` = `2ce4a9b` (mateix codi que la imatge). Remediació anirà a `security/activitat7-remediacio`, push al fork, sense merge.
- 2026-12-21 — Eines: SQLMap 1.10.12 (pip, `%APPDATA%/Python/Python314/Scripts/sqlmap.exe`); Strix 1.8.1 a `Activitat7-repos/.venv-strix` (LLM: Anthropic Claude; té `--max-budget` i `--max-turns` per limitar cost). Pendent: Nmap + Npcap i ZAP 2.17.1 (instal·ladors amb admin, els fa l'usuari).
- Bloqueig: port 3000 ocupat per `open-webui` (Pràctica IA, una altra sessió). Esperar que acabi abans d'arrencar Juice Shop.
- 2026-12-21 — Port 3000 lliure. `docker run -d --name juice-shop-a7 -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest` (lligat només a loopback: res fora de l'equip hi arriba) — `GET /rest/admin/application-version` → 200 `{"version":"20.5.0"}`.
- 2026-12-21 — Nmap 7.993 + Npcap 1.90 instal·lats per l'usuari. §5 fet: `ports.txt`; comandes de l'enunciat fallen en mode privilegiat sobre loopback → `--unprivileged`; scripts NSE forçats amb `+`; `http-enum` no conclou (SPA retorna 200 a tot), `http-sql-injection` falla internament. Complement manual amb curl. Tot a `evidencies/01_nmap/RESUM.md`.
- 2026-12-21 — ZAP: `winget install ZAP.ZAP` falla a la font msstore → `--source winget` (l'usuari). ZAP 2.17.1 instal·lat.
- 2026-12-21 — ZAP arrencat en GUI amb API (clau a `Activitat7-repos/zap-api-key.txt`, fora d'evidències) i sessió persistent `evidencies/02_zap/sessio/juice-shop-a7.session`. Context `JuiceShop-A7`, scope `http://localhost:3000.*`, **Protected Mode**. Pilotat per `tools/zap.py`.
- 2026-12-21 — §6.1 Navegació manual pel proxy amb Playwright (`tools/navega_zap.js`): 14/15 passos OK (registre d'usuari de prova, login, cistella, perfil, logout). Captures `evidencies/02_zap/navegacio/N01..N15`. Usuari de prova fictici; credencials a `Activitat7-repos/juice-test-user.json` (fora d'evidències, no a l'informe).
- 2026-12-21 — §6.2 Spider tradicional (754 URLs, moltes artificials per la SPA) + **AJAX Spider** (512 resultats, headless chrome) + Passive Scan. 1832 missatges. Alertes passives: 1 High, 1541 Medium, 93 Low, 649 Info.
- 2026-12-21 — §6.2 **Active Scan** dins l'scope: puja a **2 High** (SQL Injection CWE-89, Llibreria JS vulnerable CWE-1395), 7 tipus Medium, 6 Low, 3 Info. Informe exportat `evidencies/02_zap/informe_zap.html` + `.xml`. §6.3 triatge de 7 alerts a l'informe.
- 2026-12-21 — **§7 SQLMap FET**. ZAP marca SQLi a `/rest/user/login` (param email) i `/rest/products/search` (param q). Validat q: SQLMap amb nivell per defecte no la marca (tancament `'))`); amb evidència de 500+SQLITE_ERROR → escalada documentada `--dbms sqlite --technique U --prefix "'))" --level 5 --risk 3` → **confirmada UNION 10 columnes, SQLite 3.44.2**. PoC manual mínima (col 2→`name`): llista de taules, 148 usuaris, `admin@juice-sh.op`. Sense bolcat massiu. Evidències a `03_sqlmap/` (req_search.txt, log_sqlmap_search.txt, poc_manual.txt, S01_sqlmap_poc.png, RESUM.md).
- 2026-12-21 — Informe: `informe/genera_informe.js` (reutilitza toolchain docx de PracticaIA, interlineat 1,5, marcadors grocs). 12 apartats + annex; §1-7 i §10 amb dades reals; 3 figures (N01 ports, S01 PoC, Z04 alertes ZAP). Taula consolidada V01-V08. Pendent omplir en groc: Strix (§7.1-7.2, §8), SCA/secrets (§9), remediació+re-test (§11), i captures GUI Z01-Z03/Q01/R01.
- 2026-12-21 — **CANVI DE PLA**: en lloc de Strix, la revisió agentic (§7.2, §8) la fa un **agent de Claude Code** (lectura del fork). Informe actualitzat (23 refs Strix→agent; carpeta 05_strix→05_agent). A l'informe es declara l'ús de l'agent i es separa evidència d'eina vs interpretació IA (ho exigeix l'enunciat §16).
- 2026-12-21 — **§8.1 SAST FET**: SonarQube dedicat A7 en Docker (`sonarqube-a7`, 127.0.0.1:9001, no toca el :9000 de la QE). Scanner Docker (`run_sonar_a7.ps1`) analitza el fork (només fonts). Token a l'entorn de l'usuari (`SONAR_TOKEN_A7`), llegit per `fetch_sonar_a7.ps1`, mai a fitxers. Resultat: 35.582 línies, **56 vulnerabilitats**. 5 findings triats (F01-F05, tots a lib/insecurity.ts excepte F05 a lib/xml.ts). RESUM a 04_sast.
- 2026-12-21 — **§10 SCA+secrets FET**: `npm audit` = 70 paquets vulnerables (10 crítics). Triats SCA-01 jsonwebtoken 0.4.0 (directe, usat a l'auth), SCA-02 marsdb, SCA-03 crypto-js (transitiva). Secrets SEC-01 clau RSA (lib/insecurity.ts:21), SEC-02 HMAC (:42), SEC-03 fitxers a encryptionkeys/ — sense reproduir valors. RESUM a 06_sca_secrets.
- 2026-12-21 — Agent de Claude llançat (general-purpose) per §7.2 i §8 → escriu a 05_agent/sast_review.md i complementari.md. EN CURS.
- PENDENT: incorporar la sortida de l'agent a l'informe (§7.2, §8), remediació+re-test del finding SQLi (§11, branca al fork sense merge), captures GUI opcionals (Z01-Z03, Q01 Sonar), tancar §1 i §12, PDF final.

- 2026-12-21 — Agent ACABAT: `05_agent/sast_review.md` (5 findings + cadena d'atac; F04 i F05 reclassificats com a falsos positius parcials, F05 risc real = XXE) i `05_agent/complementari.md` (surface, auth amb SQLi login + algorithm confusion, IDOR a /rest/basket/:id, API sense auth). Incorporat a §7.1/§7.2/§8.
- 2026-12-21 — **§11 REMEDIACIÓ+RE-TEST FET**: branca `security/activitat7-remediacio` (commit 36f5227, autor Seiki, sense atribució Claude, SENSE push/merge). Fix a routes/search.ts = consulta parametritzada bind :q. Re-test: contenidor `juice-shop-fix` (3002) amb el build corregit; abans/després a `07_retest/` (retest.txt, fix_search.diff, log_sqlmap_retest.txt, R01). SQLMap: abans injectable, després NO. Funcionalitat intacta.
- 2026-12-21 — Informe: 3 marcadors grocs restants = captures GUI de ZAP (Z01 context, Z02 sites, Z03 spider), opcionals. 5 figures ja inserides (N01, Q01, S01, Z04, R01). Falta exportar PDF final.
- Contenidors en marxa (es poden aturar): `juice-shop-a7` (3000, vulnerable), `juice-shop-fix` (3002, corregit), `sonarqube-a7` (9001). ZAP obert amb sessió a 02_zap/sessio.

- 2026-12-21 — Figures Z01-Z03 generades amb dades REALS de ZAP (API) i estil de panell (`tools/captura_zap_panels.js`), perquè ZAP corria com a procés Java no identificable pel control d'escriptori. L'evidència primària de ZAP segueix sent l'informe exportat HTML/XML. Informe: **0 marcadors grocs, 8 figures**. Només falta exportar el PDF.

- 2026-12-21 — Paquet de lliurament preparat: `LLIURAMENT_Activitat7_Seiki.zip` (65 fitxers) amb informe DOCX+PDF, totes les evidències (excepte blobs de sessió ZAP), carpeta `remediacio/` (diff + branca/commit) i `LLIURAMENT_README.md` amb la taula de correspondència §14. PDF exportat des de Word amb índex actualitzat. Secret HMAC verificat absent del PDF.
