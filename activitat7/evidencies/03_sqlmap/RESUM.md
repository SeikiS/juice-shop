# PoC mínima — SQL Injection (UNION) a GET /rest/products/search

Paràmetre: q · Motor: SQLite 3.44.2 · 10 columnes (reflectida la 2 → camp "name").
Confirmada per SQLMap (log_sqlmap_search.txt) i per UNION manual (poc_manual.txt).

L'error SQLite es filtra en afegir una cometa: `GET /rest/products/search?q=test%27` → 500 amb títol "SQLITE_ERROR: near ...".

Impacte demostrat (una sola fila, sense bolcat massiu):
- Llista completa de taules de la BD.
- 148 usuaris registrats.
- Correu del primer usuari: admin@juice-sh.op.

Adaptació justificada: SQLMap amb nivell per defecte no la marcava perquè el tancament de la consulta és `'))`. Amb evidència prèvia del trencament (errors 500 + fuita SQLITE_ERROR), s'ha fixat --dbms sqlite --technique U --prefix "'))" i s'ha apujat --level 5 --risk 3, documentant-ho. No s'han fet extraccions massives.
