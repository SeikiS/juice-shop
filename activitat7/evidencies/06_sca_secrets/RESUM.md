# §10 SCA i secrets

## 10.1 Dependències / SCA (npm audit)
Eina: `npm audit` sobre el `package.json` del fork. Resum: **70 paquets vulnerables** (10 crítics, 26 high, 32 moderate, 2 low). Evidència: `npm_audit.json`.

Findings seleccionats (criteri: crítics, dependència directa i realment usada en codi exposat):

| ID | Paquet (versió) | Sev. | S'usa? | Vulnerabilitat | Relació amb l'exposició | Remediació |
|----|-----------------|------|--------|----------------|------------------------|------------|
| SCA-01 | jsonwebtoken 0.4.0 | Crítica | Sí — `lib/insecurity.ts`, `routes/authenticatedUsers.ts`, `routes/passkey.ts` | Verification Bypass (es pot acceptar un token no verificat correctament) | Afecta directament l'autenticació de tota l'API (JWT) | Actualitzar a una versió ≥ 9.x i verificar sempre amb algorisme explícit |
| SCA-02 | marsdb ^0.6.11 | Crítica | Sí (declarada com a dependència directa) | Command Injection | Base de dades en memòria usada per l'app | Substituir o actualitzar; validar que no rep entrada d'usuari sense sanejar |
| SCA-03 | crypto-js (transitiva) | Crítica | Transitiva (no importada directament al codi font) | PBKDF2 molt més feble de l'esperat | Impacte depèn de qui la usa; prioritat menor en ser indirecta | Actualitzar la dependència pare |

Lliçó (enunciat): un finding d'SCA no és una vulnerabilitat explotable per defecte. SCA-01 es prioritza perquè és **directa i usada al camí d'autenticació**; SCA-03 és transitiva i cal context per decidir-ne l'impacte.

## 10.2 Secrets
Detecció creuada amb la baseline SAST (regles `secrets:S6706` i `typescript:S6437`) i revisió del repositori. **No es reprodueix cap valor sencer.**

| ID | Secret | Ubicació (versionat) | Validació | Remediació |
|----|--------|----------------------|-----------|------------|
| SEC-01 | Clau privada RSA codificada | `lib/insecurity.ts:21` (al codi font, no en un fitxer de secrets) | Real: és la clau que signa els JWT (`authorize()` a la línia 55). En estar al codi, qualsevol que llegeixi el repo pot forjar tokens. | Treure-la del codi, moure-la a un gestor de secrets / variable d'entorn i **rotar-la** |
| SEC-02 | Secret HMAC codificat | `lib/insecurity.ts:42` | Real: clau fixa d'HMAC-SHA256 | Externalitzar a secret store i rotar |
| SEC-03 | Fitxers de claus al repo | `encryptionkeys/` (jwt.pub, premium.key), `ctf.key` | A revisar: alguns són públics per disseny (jwt.pub), d'altres no haurien de ser al repo | Inventariar i treure del control de versions els que siguin sensibles |

Nota: Juice Shop és vulnerable per disseny, de manera que aquests secrets hi són a propòsit; tot i així es documenten amb el procediment real (no exposar, identificar on es versiona, proposar rotació).
