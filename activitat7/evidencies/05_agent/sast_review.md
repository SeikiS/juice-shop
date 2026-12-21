# Revisió SAST (agent de seguretat) — OWASP Juice Shop

- **Repositori:** `C:\Users\catse\Activitat7-repos\juice-shop`
- **Branca / commit:** `activitat7-base` / `2ce4a9b` (v20.5.0)
- **Mode:** només lectura (Read/Grep/Glob). Cap execució ni modificació del repositori.
- **Entorn:** aplicació deliberadament vulnerable, laboratori universitari.
- **Convenció:** EVIDÈNCIA = el que és literalment al codi (ruta:línia). HIPÒTESI = interpretació de l'agent.
- **Classificació:** CONFIRMAT / SOSPITA / HARDENING / possible fals positiu.

> Nota de context: molts "defectes" de Juice Shop són intencionats (reptes CTF). Es marquen igualment pel seu valor didàctic i perquè il·lustren bé el patró real que una eina SAST detecta.

---

## F01 — `typescript:S4790` · MD5 feble · `lib/insecurity.ts:41`

**Flux funcional afectat:** la funció `hash()` és la primitiva de hash de contrasenyes de tota l'aplicació. S'usa en el login (`routes/login.ts:34`), canvi de contrasenya (`routes/changePassword.ts:39,54`), verificació 2FA (`routes/2fa.ts:107,152`) i generació d'identificadors de comanda (`routes/order.ts:40`).

**EVIDÈNCIA** (`lib/insecurity.ts:41`):
```ts
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```
Ús com a hash de contrasenya a `routes/login.ts:34`:
```ts
... AND password = '${security.hash(req.body.password || '')}' ...
```

**HIPÒTESI:** MD5 és criptogràficament trencat i, a més, aquí s'aplica **sense salt ni factor de cost**. Les contrasenyes d'`Users.password` són doncs hashos MD5 no salats, altament vulnerables a rainbow tables i cracking per GPU. Qualsevol filtració de la taula `Users` (p. ex. via la SQLi confirmada, veure "Cadena d'atac") permet recuperar contrasenyes en text pla de manera trivial.

**Classificació:** CONFIRMAT (algorisme feble clarament present i usat per a credencials).

**Remediació mínima:** substituir per un algorisme amb salt i cost, p. ex. `bcrypt`/`argon2`:
```ts
import bcrypt from 'bcryptjs'
export const hashPassword = (data: string) => bcrypt.hashSync(data, 12)
// verificació: bcrypt.compareSync(input, stored)
```
I migrar la comparació del login a verificació de hash en lloc d'incrustar el hash dins la query SQL.

---

## F02 — `secrets:S6706` · Clau privada RSA codificada · `lib/insecurity.ts:21`

**Flux funcional afectat:** `privateKey` és la clau amb què es **signen tots els JWT** de sessió (`authorize()`, `lib/insecurity.ts:54`, algorisme RS256) i també la clau HMAC del `deluxeToken()` (`lib/insecurity.ts:150`).

**EVIDÈNCIA** (`lib/insecurity.ts:21`):
```ts
const privateKey = '-----BEGIN RSA PRIVATE KEY-----\r\n<REDACTAT — clau privada no reproduïda> -----END RSA PRIVATE KEY-----'
```
Ús a `lib/insecurity.ts:54`:
```ts
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
```
Verificació amb la pública (`lib/insecurity.ts:20,55`): `publicKey = fs.readFileSync('encryptionkeys/jwt.pub', ...)`.

**HIPÒTESI:** com que la clau privada RSA és al codi font (i la pública és al repositori), **qualsevol persona amb accés al repo pot signar JWT arbitraris vàlids**, incloent-hi un token amb `data.role = 'admin'`. `verify()` (`:55`) només comprova la signatura contra la pública, així que un token forjat amb aquesta privada passarà totes les comprovacions. És el vector més directe de falsificació d'admin (més directe que F04).

**Classificació:** CONFIRMAT (secret privat clarament incrustat i és la clau de signatura de sessió).

**Remediació mínima:** carregar la clau privada d'un secret extern (variable d'entorn / gestor de secrets / fitxer fora del VCS) i rotar la clau exposada; mai hardcodejar-la:
```ts
const privateKey = fs.readFileSync(process.env.JWT_PRIVATE_KEY_PATH, 'utf8')
```

---

## F03 — `typescript:S6437` · Secret HMAC codificat · `lib/insecurity.ts:42`

**Flux funcional afectat:** `hmac()` s'utilitza per validar la resposta a la pregunta de seguretat en el reset de contrasenya (`routes/resetPassword.ts:41`: `security.hmac(answer) === data.answer`).

**EVIDÈNCIA** (`lib/insecurity.ts:42`):
```ts
export const hmac = (data: string) => crypto.createHmac('sha256', '<REDACTAT — secret no reproduït (§10.2)>').update(data).digest('hex')
```

**HIPÒTESI:** la clau HMAC és fixa i pública al codi, de manera que l'HMAC perd la propietat de secret: qualsevol pot recalcular `hmac(answer)` i no aporta integritat/autenticitat reals. Impacte menor que F02 perquè no governa la sessió, però segueix sent un secret estàtic. (Nota: `deluxeToken()` a `:150` fa servir una clau HMAC diferent — la `privateKey` de F02 — cosa que agreuja F02.)

**Classificació:** CONFIRMAT (secret codificat). Impacte pràctic moderat/baix.

**Remediació mínima:** moure la clau a configuració/secret extern i rotar-la:
```ts
export const hmac = (data: string) => crypto.createHmac('sha256', config.get('secrets.hmacKey')).update(data).digest('hex')
```

---

## F04 — `typescript:S2245` · `Math.random()` per a secret JWT · `lib/insecurity.ts:53` (`denyAll()`)

**Flux funcional afectat:** `denyAll()` és el middleware que ha de **bloquejar** rutes (p. ex. `PUT/DELETE /api/Users/:id`, `/api/Challenges/:id`, `DELETE /api/Products/:id`, etc. a `server.ts:396-460`).

**EVIDÈNCIA** (`lib/insecurity.ts:53`):
```ts
export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)
```

**HIPÒTESI:** aquí `Math.random()` **no** s'usa per generar un token que s'hagi de validar, sinó per fixar un secret aleatori que fa que *cap* token (signat amb RS256/la clau real) validi mai → l'efecte buscat és denegar sempre. Per tant, l'alerta de "PRNG no criptogràfic per a un secret" és en gran part un **fals positiu quant a la intenció** (no s'emet cap credencial a partir d'aquest valor). Risc teòric residual: `Math.random()` és predictible; si un atacant pogués predir la sortida i la llibreria acceptés algorismes febles (p. ex. `none`/HS256 amb aquest "secret"), podria intentar forjar un token acceptat per `denyAll()`. En la configuració actual (sense `algorithms` explícits) això és especulatiu.

**Classificació:** possible FALS POSITIU quant a l'objectiu de l'alerta + HARDENING (ús fràgil d'un PRNG no criptogràfic per a un control de seguretat).

**Remediació mínima:** no dependre d'un secret aleatori per denegar; usar un middleware explícit de denegació o, si cal un secret impossible, generar-lo amb `crypto.randomBytes` i fixar `algorithms: ['RS256']`:
```ts
export const denyAll = () => (req, res) => res.status(401).json({ error: 'Unauthorized' })
```

---

## F05 — `typescript:S1523` · Execució dinàmica de codi · `lib/xml.ts:38`

**Flux funcional afectat:** `parseXmlString()` processa pujades XML (`/file-upload` → `handleXmlUpload`, `server.ts:339`).

**EVIDÈNCIA** (`lib/xml.ts:34-38`):
```ts
const sandbox = { libxml2, data, option }
vm.createContext(sandbox)
const xmlDoc = vm.runInContext('libxml2.XmlDocument.fromString(data, { option })', sandbox, { timeout: timeoutMs })
```
Opcions de parseig (`lib/xml.ts:35`): `XML_PARSE_NOENT | XML_PARSE_DTDLOAD | ...` i registre de proveïdors de FS (`lib/xml.ts:21-22`).

**HIPÒTESI:** l'alerta S1523 (execució dinàmica de codi via `vm.runInContext`) és en bona part un **fals positiu quant a injecció de codi**: la cadena executada és **constant** i les dades de l'usuari (`data`) entren només com a variable del sandbox, no concatenades al codi. El `vm` aquí s'usa deliberadament per aplicar un `timeout` i aturar bombes d'expansió d'entitats. **El risc real no és RCE per S1523, sinó XXE**: `XML_PARSE_NOENT` + `XML_PARSE_DTDLOAD` + `xmlRegisterFsInputProviders()` habiliten resolució d'entitats externes (p. ex. `file:///etc/passwd`) i expansió d'entitats (billion laughs). El `vm` NO aïlla el sistema de fitxers del WASM.

**Classificació:** possible FALS POSITIU per a S1523 (no hi ha injecció de codi) — però **CONFIRMAT XXE** com a risc subjacent real (configuració intencionadament insegura del parser).

**Remediació mínima:** no cal eliminar el `vm` per S1523; per al risc real, desactivar entitats externes i càrrega de DTD:
```ts
const option = libxml2.ParseOption.XML_PARSE_NOBLANKS | libxml2.ParseOption.XML_PARSE_NOCDATA // sense NOENT ni DTDLOAD
// i NO registrar xmlRegisterFsInputProviders()
```

---

## Taula de comparació SAST ↔ agent

| Finding SAST | Revisió de l'agent | Coincideixen? | Conclusió |
|---|---|---|---|
| F01 `S4790` MD5 feble (`insecurity.ts:41`) | Hash de contrasenya MD5 sense salt, usat a login/2FA/canvi contrasenya | Sí | CONFIRMAT |
| F02 `S6706` clau privada RSA codificada (`:21`) | Clau de signatura JWT RS256 incrustada → forja de JWT admin | Sí | CONFIRMAT (crític) |
| F03 `S6437` secret HMAC codificat (`:42`) | Clau HMAC fixa usada al reset de contrasenya | Sí | CONFIRMAT (impacte baix/mitjà) |
| F04 `S2245` `Math.random()` secret JWT (`:53`) | El valor serveix per denegar sempre; no s'emet credencial | Parcialment | Possible FALS POSITIU + HARDENING |
| F05 `S1523` exec. dinàmica (`xml.ts:38`) | Codi executat constant; el risc real és XXE, no injecció de codi | No (reclassificat) | FALS POSITIU per S1523; CONFIRMAT XXE subjacent |

---

## Cadena d'atac (F01 + F02 + SQLi confirmada)

Context: a `GET /rest/products/search` (paràmetre `q`) hi ha SQLi confirmada per concatenació directa (`routes/search.ts:23`):
```ts
`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`
```

**Pas 1 — Exfiltració (SQLi → `Users`).** Amb un `UNION SELECT` sobre el param `q` es llegeix la taula `Users`, incloent-hi `email` i `password`. EVIDÈNCIA que `password` és aquí consultable i que el mateix repte ho valida: `routes/search.ts:28-39` recorre `UserModel.findAll()` i comprova que la resposta conté `users.data[i].password`.

**Pas 2 — Cracking (F01).** Els valors de `password` són hashos **MD5 sense salt** (`insecurity.ts:41`, usats com a credencial a `login.ts:34`). Es cracken offline de manera trivial (rainbow tables / diccionari) → recuperació de contrasenyes en text pla, inclosa potencialment la de l'administrador.

**Pas 3 — Falsificació de JWT d'admin (F02).** Independentment del pas 2, com que la **clau privada RSA és al codi** (`insecurity.ts:21`) i `authorize()` signa amb RS256 (`:54`) mentre `verify()` només comprova la signatura amb la pública (`:55`), un atacant pot **forjar directament** un JWT amb `data.role = 'admin'` i `data.email` d'un compte admin. Aquest token passa `verify()` i tots els guards basats en rol (`isAccounting`, `isDeluxe`, etc., `:154-173`) i les rutes administratives.

**Confluència:** F01 dóna accés via credencials recuperades (SQLi → hashos MD5 → login legítim), i F02 dóna accés via forja de token (RS256 amb clau privada exposada). Qualsevol de les dues vies porta a control administratiu; la SQLi n'és el multiplicador perquè materialitza el pas 1. També cal recordar que la SQLi del login (`login.ts:34`) permet, per si sola, un bypass d'autenticació clàssic (`' OR 1=1 --`) sense necessitar ni F01 ni F02.

---

## Límits (què NO s'ha pogut determinar només amb el codi)

- **Explotabilitat efectiva de la SQLi UNION** quant a nombre/ordre de columnes i tipus: depèn de l'esquema real en execució (SQLite). Cal validació dinàmica.
- **F04:** no s'ha pogut confirmar si la configuració d'`express-jwt` accepta algorismes febles (`none`/HS256) sense `algorithms` explícits; la via de forja predint `Math.random()` queda com a hipòtesi no verificada sense proves en runtime.
- **F05/XXE:** la resolució real de `file:///etc/passwd` i l'abast del sandbox WASM/FS depenen de la plataforma i de `libxml2-wasm` en execució; només s'ha confirmat la configuració insegura, no l'exfiltració concreta.
- **Caducitat/revocació de sessió:** l'abast real del `tokenMap` en memòria i el comportament després de 6h o d'un reinici requereixen observació dinàmica.
