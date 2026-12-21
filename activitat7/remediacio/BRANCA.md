# Remediació — ubicació del codi

- **Repositori (fork):** SeikiS/juice-shop
- **Branca:** `security/activitat7-remediacio` (sense merge ni push: pendent de revisió humana)
- **Commit:** 36f5227 — «Corregeix SQL Injection a la cerca de productes»
- **Fitxer corregit:** `routes/search.ts` — consulta parametritzada amb bind `:q` (Sequelize replacements).
- **Clon local:** `C:\Users\catse\Activitat7-repos\juice-shop`
- **Diff:** `fix_search.diff` (en aquesta carpeta)
- **Re-test:** `evidencies/07_retest/` — SQLMap abans INJECTABLE / després NO; UNION abans exfiltra `admin@juice-sh.op` / després 0 resultats; cerca normal intacta.
