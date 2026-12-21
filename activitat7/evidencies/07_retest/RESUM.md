# §11 Remediació i re-test — SQL Injection a /rest/products/search

## Causa
`routes/search.ts:23` construïa la consulta concatenant directament el paràmetre `q`:
`...WHERE name LIKE '%${criteria}%'...`. Qualsevol cometa tanca la cadena i permet injectar SQL (UNION).

## Correcció (branca security/activitat7-remediacio, commit 36f5227)
Consulta parametritzada amb bind `:q`; les cometes de l'entrada passen a ser dades, no codi:
```ts
models.sequelize.query(
  'SELECT * FROM Products WHERE ((name LIKE :q OR description LIKE :q) AND deletedAt IS NULL) ORDER BY name',
  { replacements: { q: `%${criteria}%` } }
)
```
Diff complet: `fix_search.diff`. **Branca local al fork, sense merge ni push** (revisió humana).

## Desplegament del re-test
El contenidor executa JS compilat. S'ha aplicat la mateixa correcció a `build/routes/search.js` i s'ha
desplegat en un contenidor nou `juice-shop-fix` (port 3002), deixant intacte el vulnerable a 3000 per comparar.

## Resultat (abans 3000 vs després 3002) — fitxer retest.txt
| Prova | Abans (vulnerable) | Després (corregit) |
|-------|--------------------|--------------------|
| Cerca normal `apple` | 200, 3 resultats | 200, 3 resultats (funcionalitat intacta) |
| Cometa `test'` | **500 SQLITE_ERROR** (trencament) | 200, 0 resultats (cometa tractada com a dada) |
| UNION exfiltra email | 200, exfiltra `admin@juice-sh.op` | 200, 0 resultats, **res exfiltrat** |

Re-test amb l'eina que el va detectar (SQLMap, mateixes opcions): abans *«is injectable»*; després
*«GET parameter 'q' does not seem to be injectable»* (`log_sqlmap_retest.txt`).

## Conclusió
El finding V01 queda **tancat**: la injecció desapareix i la funcionalitat de cerca es manté.
