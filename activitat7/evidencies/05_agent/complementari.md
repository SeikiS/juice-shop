# Anàlisis complementàries (agent de seguretat) — OWASP Juice Shop

- **Repositori:** `C:\Users\catse\Activitat7-repos\juice-shop` · branca `activitat7-base` · commit `2ce4a9b` (v20.5.0)
- **Mode:** només lectura. EVIDÈNCIA (codi, ruta:línia) vs HIPÒTESI (interpretació). Classificació: CONFIRMAT / SOSPITA / HARDENING.

---

## 1. Surface mapping (registre de rutes del backend)

**Com es munten les rutes.** Tota la configuració viu a `server.ts`, funció `configureApp()` (`server.ts:171`). Hi ha tres grans famílies:

1. **Rutes autogenerades `/api/*`** via `finale` (ORM REST sobre els models Sequelize): `finale.initialize({ app, sequelize })` (`server.ts:518`) i el bucle `autoModels` (`server.ts:520-544`) que crea `/api/<Model>s` i `/api/<Model>s/:id` per a User, Product, Feedback, BasketItem, Challenge, Complaint, Recycle, SecurityQuestion, SecurityAnswer, Address, PrivacyRequest, Card, Quantity, Hint.
2. **Rutes REST a mida `/rest/*`** registrades manualment (`server.ts:633-683`).
3. **Middlewares d'autorització per prefix** declarats ABANS de finale (`server.ts:385-485`), que és el que de fet protegeix (o no) les rutes autogenerades.

**Endpoints interessants (8-12):**

| Endpoint | Ruta:línia | Observació | Classif. |
|---|---|---|---|
| `GET /metrics` | `server.ts:714` i `:769` | Prometheus sense cap middleware d'auth (repte `exposedMetricsChallenge`) | CONFIRMAT |
| `GET /rest/admin/application-configuration` | `server.ts:644` | "admin" al path però sense `isAuthorized()` | CONFIRMAT |
| `GET /rest/admin/application-version` | `server.ts:643` | igual, sense auth | HARDENING |
| `GET /api/Users` | `server.ts:393` | `isAuthorized()` però exclou només `password`/`totpSecret` (`:521`); llista tots els usuaris | SOSPITA |
| `/ftp` directory listing + descàrrega | `server.ts:292-294` | `serveIndex` sobre `ftp/` (repte `directoryListingChallenge`) | CONFIRMAT |
| `/encryptionkeys` listing | `server.ts:300-301` | exposa material de claus | CONFIRMAT |
| `/support/logs` listing | `server.ts:304-306` | accés a logs (`accessLogDisclosureChallenge`) | CONFIRMAT |
| `GET /rest/products/search?q=` | `server.ts:639` | SQLi confirmada (veure sast_review) | CONFIRMAT |
| `POST /file-upload` | `server.ts:339` | XML (XXE) + YAML + ZIP (slip) | CONFIRMAT |
| `GET /rest/order-history/orders` | `server.ts:662` | `isAccounting()` — ruta sensible amb rol | HARDENING |
| `POST /b2b/v2/orders` | `server.ts:686` | B2B, protegit per `/b2b/v2` isAuthorized (`:454`) | — |
| `app.use(cors())` global | `server.ts:183-184` | CORS totalment obert ("Allow everything") | CONFIRMAT |

---

## 2. Autenticació i sessió

**Login (`routes/login.ts`).**
- **SQLi al login — CONFIRMAT.** `routes/login.ts:34`:
```ts
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, ...)
```
L'`email` s'interpola sense cap sanejament → bypass clàssic `' OR 1=1 --` (reptes `loginAdminChallenge`/`loginBenderChallenge`/`loginJimChallenge`). *Mitigació:* usar consultes parametritzades/ORM amb binds.
- **Hash de contrasenya:** MD5 sense salt (`lib/insecurity.ts:41`), veure sast_review F01. CONFIRMAT.

**Generació de JWT.** `security.authorize()` (`lib/insecurity.ts:54`) signa amb `privateKey` **hardcodejada** (RS256, `expiresIn: '6h'`). La clau és al codi (`insecurity.ts:21`) → forja de tokens (sast_review F02). CONFIRMAT.

**Validació de token.** `verify()` (`insecurity.ts:55`) delega a `jws.verify(token, publicKey)`. 
- **SOSPITA (algorithm confusion / unsigned):** el codi de reptes a `routes/verify.ts:86-138` demostra que l'app reacciona a tokens amb `alg: 'none'` (`jwtUnsignedChallenge`, `:88`) i `alg: 'HS256'` (`jwtForgedChallenge`, `:91`). La verificació principal no fixa una allowlist d'algorismes explícita a `verify()`, patró típic d'algorithm confusion. *Mitigació:* fixar `algorithms: ['RS256']` a totes les verificacions.

**Sessió / logout / caducitat.**
- **HARDENING:** les sessions es guarden en un mapa en memòria `authenticatedUsers.tokenMap` (`insecurity.ts:70-91`); `updateAuthenticatedUsers()` (`:186-197`) hi reinsereix qualsevol token vàlid signat per la pública, fins i tot per cookie `token`. No hi ha revocació real de token: un JWT vàlid continua acceptant-se fins l'`exp` (6h) encara que l'usuari "tanqui sessió". *Mitigació:* llista de revocació / tokens de curta durada + refresh.
- **HARDENING:** `res.cookie('token', token)` (`:192`) es fixa sense flags `HttpOnly`/`Secure`/`SameSite` explícits aquí. *Mitigació:* fixar aquests atributs.

---

## 3. Autorització (horitzontal/vertical, IDOR/BOLA)

- **IDOR a `GET /rest/basket/:id` — CONFIRMAT (BOLA).** `routes/basket.ts:15-37`: `BasketModel.findOne({ where: { id } })` recupera el cistell **només per `:id`**, sense comprovar que el `bid` del token coincideixi amb `:id`. De fet el codi del repte ho confirma (`basket.ts:21-25`), que marca el repte resolt precisament quan `user.bid != id`. Hi ha `isAuthorized()` sobre `/rest/basket/:id` (`server.ts:429`) però **no** validació de propietat. *Mitigació:* comprovar `basket.UserId === tokenUser.id` (o `bid === id`) abans de retornar.

- **Autorització horitzontal per `UserId` del cos — SOSPITA.** `security.appendUserId()` (`insecurity.ts:175-184`) escriu `req.body.UserId` a partir del token, cosa que protegeix algunes rutes (Cards, Addresss, Wallet). Però per a les rutes `/api/*` autogenerades per finale, el control de propietat recau en aquest patró i en els middlewares per prefix; recursos com `/api/Feedbacks` (POST permès sense login, `server.ts:390`) poden associar-se a `UserId` arbitraris. Cal validació dinàmica per confirmar l'abast.

- **Autorització vertical (rol) feble — SOSPITA/CONFIRMAT.** Els guards de rol (`isAccounting` `:154`, `isDeluxe` `:165`, `isCustomer` `:170`) decideixen a partir de `decode(token).data.role`. Com que els tokens es poden forjar (clau privada exposada, F02) o manipular (algorithm confusion, §2), l'autorització vertical és eludible. A més, `PUT /api/Products/:id` està comentat (`server.ts:400`), deixant la modificació de productes sense el guard previst (repte `changeProductChallenge`). *Mitigació:* resoldre F02/algorithm confusion i restaurar els guards.

- **`DELETE`/`PUT` "protegits" amb `denyAll()` — veure F04.** `server.ts:396-460` fa servir `denyAll()` (`insecurity.ts:53`) per bloquejar, que depèn d'un secret `Math.random()`; funciona com a denegació però és un patró fràgil. HARDENING.

---

## 4. API security (dades sensibles / manca de control d'accés)

- **`GET /metrics` sense autenticació — CONFIRMAT.** `server.ts:714` i `server.ts:769` registren l'endpoint Prometheus sense cap middleware. Exposa mètriques internes (comptadors per ruta, versió, etc.). Una eina DAST ho detectaria com a endpoint 200 sense auth amb dades d'infra. *Mitigació:* protegir darrere auth/xarxa interna.

- **`/rest/admin/application-configuration` sense auth — CONFIRMAT.** `server.ts:644`: `retrieveAppConfiguration()` registrat sense `isAuthorized()`, malgrat el prefix `admin`. Pot filtrar configuració de l'aplicació. *Mitigació:* exigir rol admin.

- **`/ftp`, `/encryptionkeys`, `/support/logs` navegables — CONFIRMAT.** `server.ts:292-306`: directory listing via `serveIndex` i descàrrega de fitxers (claus, logs). Una DAST hi veuria llistats de directori i descàrregues sensibles (`jwt.pub`, backups, access logs). *Mitigació:* desactivar el listing i restringir l'accés.

- **`GET /api/Users` llista usuaris — SOSPITA.** `server.ts:393` amb `isAuthorized()` i exclusió només de `password`/`totpSecret` (`server.ts:521`). Qualsevol usuari autenticat pot enumerar tots els comptes (emails, rols). Combinat amb la SQLi, el `password` sí que és exfiltrable per una altra via (search). *Mitigació:* limitar `/api/Users` a admin i retornar només el propi usuari.

**Relació amb una eina DAST:** una DAST (ZAP/Burp) detectaria directament: (a) endpoints 200 sense auth (`/metrics`, `/rest/admin/application-configuration`), (b) directory listing (`/ftp`, `/encryptionkeys`, `/support/logs`), (c) SQLi reflectida a `/rest/products/search?q=`, (d) CORS obert (`Access-Control-Allow-Origin: *`, `server.ts:184`), (e) IDOR a `/rest/basket/:id` iterant l'id. El que la DAST NO veu fàcilment i el SAST sí: l'origen (clau privada hardcodejada, MD5, algorismes JWT).

---

## Límits (què NO s'ha pogut determinar només amb el codi)

- **IDOR de basket i enumeració de Users:** cal confirmar dinàmicament que no hi ha un guard de propietat aplicat per finale o per un middleware no evident en lectura estàtica.
- **Algorithm confusion JWT:** la lectura mostra indicis (reptes `none`/HS256) però no s'ha pogut confirmar la configuració efectiva d'`express-jwt`/`jws` en runtime; cal provar tokens forjats contra endpoints reals.
- **CORS:** l'impacte real depèn de si s'usen cookies/credencials cross-origin; cal validació amb peticions reals.
- **`/api/Feedbacks` i associació de `UserId`:** l'abast de l'assignació arbitrària d'`UserId` requereix proves dinàmiques.
- **Flags de cookie i capçaleres de seguretat efectives:** helmet aplica part de la protecció (`server.ts:187-194`), però la configuració final (CSP, HSTS) només es pot comprovar amb respostes HTTP reals.
