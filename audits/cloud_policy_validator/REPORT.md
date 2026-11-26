# Auditoría estática: `components/policy/core/common/cloud/cloud_policy_validator.cc`

> Revisión defensiva de código fuente, solo estática. Ningún hallazgo se ha comprobado aún en un build real de Chromium.
> Severidad estimada: **ninguno es por sí solo una vulnerabilidad explotable** sin compromiso previo del servidor DM o de las claves de firma. Son endurecimientos (defense‑in‑depth) y candidatos a verificar.

## 1. Flujo y propósito

Valida un `em::PolicyFetchResponse` recibido del servidor DM (o leído de la caché en disco) antes de aplicar la política.

1. El llamador configura las comprobaciones con `Validate*()`. Cada una activa un bit en `validation_flags_` y guarda el valor esperado.
2. `StartValidation()` mueve el validador al `background_task_runner_`. Allí `PerformValidation()` llama a `RunValidation()` y después a `RunChecks()`. Al terminar, `ReportCompletion()` se publica en el hilo de origen.
3. `RunChecks()` hace lo siguiente, en este orden:
   - rechaza la respuesta si `error_code != 200` o si `error_message` no está vacío;
   - parsea `policy_data` y crea `policy_data_`;
   - ejecuta la tabla de checks ordenada por severidad y se detiene en el primer fallo.
4. Estado resultante: `status_`, `policy_data_` (ya parseado) y `value_validation_issues_`.

Cadena de confianza de claves:
- **Clave raíz de verificación** (`verification_key_`, embebida o por flag): firma `PublicKeyVerificationData{new_public_key, domain}`. Hay además un formato obsoleto (`DEPRECATEDPolicyPublicKeyAndDomain`).
- **Clave de política**: firma `policy_data`. Si hay rotación, la clave antigua firma la nueva (`new_public_key_signature`).

## 2. Invariantes asumidas

| # | Invariante | Dónde |
|---|---|---|
| I1 | `GetValidationResult()` y los `Check*()` solo se llaman después de `RunValidation()`, porque `policy_data_` no es nulo | `GetValidationResult`, `ExtractDomainFromPolicy` |
| I2 | `verification_key_` siempre tiene valor fuera de ChromeOS, o en ChromeOS sin `--disable-policy-key-verification` | `.value()` en `CheckNewPublicKeyVerificationSignature` y `CheckCachedKey` |
| I3 | `policy_data_signature_type` puede venir del atacante, ya que no está cubierto por ninguna firma, y se toma como fiable | `GetSignatureType()` |
| I4 | El dominio de la política (`username`) y el `owning_domain_` coinciden semánticamente | `CheckPublicKeyVerificationData` frente a `CheckVerificationKeySignatureDeprecated` |
| I5 | Un dominio vacío nunca aparece firmado por la clave raíz | `CheckPublicKeyVerificationData` |
| I6 | `ValidateSignature`/`set_owning_domain` no se llaman con valores contradictorios; solo lo comprueba un `DCHECK` | setters |
| I7 | El validador es propiedad exclusiva de un hilo en cada momento; se pasa como `unique_ptr` | `StartValidation` |

## 3. Posibles puntos débiles

### H1 — El tipo de firma no está autenticado (downgrade a SHA‑1)
`GetSignatureType()` toma `policy_data_signature_type` del propio blob, y ese campo queda fuera de lo firmado. Si falta, el valor por defecto es **SHA1_RSA**. Quien controle el blob en tránsito o en la caché en disco puede forzar SHA‑1 para verificar:
- `policy_data_signature` (`CheckSignature`, `CheckInitialKey`);
- `new_public_key_signature` (rotación).

Impacto práctico: requiere una colisión o segunda preimagen SHA‑1 sobre RSA‑PKCS1 para un mensaje concreto, lo que hoy no es factible para segunda preimagen. Aun así es **debilitamiento criptográfico reportable como hardening**. Propuesta: fijar un mínimo (SHA256) por plataforma o tipo de política, o rechazar SHA1 cuando la política anterior en caché usaba SHA256.

### H2 — Comparación de dominio vacío == vacío
En `CheckPublicKeyVerificationData` se compara `public_key_data.domain() != ExtractDomainFromPolicy()`. Si `policy_data` no tiene `username` (y la autenticación es solo por `gaia_id`, que `CheckUser` acepta), `ExtractDomainFromPolicy()` devuelve `""`. Entonces un `PublicKeyVerificationData` con `domain` vacío pasaría el check. Solo es explotable si existe algún blob firmado por la raíz con dominio vacío, lo que es poco probable. Aun así conviene rechazar explícitamente `domain.empty()`, como ya hace la ruta obsoleta.

### H3 — `owning_domain_` se ignora en la ruta "nueva"
- Ruta obsoleta: el dominio firmado es `owning_domain_` (o, si falta, el de la política).
- Ruta nueva (`CheckPublicKeyVerificationData`): **siempre** usa el dominio del `username` de la política e ignora `owning_domain_`.

En consecuencia, en `CheckInitialKey` y en la rotación no se verifica que la nueva clave pertenezca al dominio al que el dispositivo o perfil ya está vinculado. Se depende de que el llamador active además `ValidateDomain`/`ValidateUser`. Conviene revisar qué llamadores (p. ej. `UserCloudPolicyStore`, `DeviceCloudPolicyStoreAsh`, `ComponentCloudPolicyStore`) **no** combinan estos checks. Ese sería el punto donde podría existir un bug real, con confusión de dominio entre clientes empresariales.

### H4 — Lista de dominios bloqueados: solo en caché y normalización parcial
`IsDomainBlockedFromPolicyCache` solo se consulta en `CheckCachedKey`, no en `CheckSignature`/`CheckInitialKey`. La normalización es solo `ToLowerASCII`: `owning_domain_` no pasa por `gaia::CanonicalizeDomain`, así que variantes como `example.com.` (punto final), espacios o IDN/punycode podrían eludir `std::ranges::contains`. Hay que comprobar si `owning_domain_` puede llegar sin canonicalizar desde prefs o caché.

### H5 — `CheckUser` con `gaia_id` presente pero vacío
`!has_username() && !has_gaia_id()` es la única comprobación de presencia. Un blob con `gaia_id = ""` y sin `username` pasa a la rama de username y compara `expected` con `""`. Solo falla de forma segura si `username_` no está vacío. Si un llamador usa `ValidateUsernameAndGaiaId("", id)`, se acepta cualquier usuario. Recomendación: rechazar presencia con valor vacío y hacer `CHECK(!username_.empty() || !gaia_id_.empty())`.

### H6 — Robustez / memoria
- `GetValidationResult()` desreferencia `policy_data_` sin comprobar nulo (I1). Llamarlo antes de validar produce una desreferencia nula. Es un bug de uso de la API y no es alcanzable desde la red.
- Los setters solo protegen con `DCHECK` (I6). En release, una segunda llamada sobrescribe la clave o el dominio en silencio.
- `ValidateAgainstCurrentPolicy(nullptr, …)` usa `base::Time()`, cuyo valor es negativo en ms Unix. Se acepta cualquier timestamp, comportamiento aparentemente intencional que conviene documentar.
- `CheckDMToken`/`CheckDeviceId` con `*_NOT_REQUIRED` y valor esperado vacío aceptan cualquier valor, lo que es correcto por diseño.

No se aprecian desbordamientos: todo usa `std::string` y protobuf, y `VerifySignature` rechaza claves que no sean RSA o SPKI.

## 4. Verificación y parche

- Pruebas unitarias: `cloud_policy_validator_hardening_unittest.cc` (se añaden a `components/policy/core/common/BUILD.gn` → `unit_tests`; usa `PolicyBuilder`/`UserPolicyBuilder`).
- Fuzzer: `cloud_policy_validator_fuzzer.cc` (libprotobuf-mutator / libFuzzer). Se ejecuta en un checkout local con `use_libfuzzer=true is_asan=true`.
- Parche propuesto: `hardening.patch`.

Pasos para reproducir:
```
gn gen out/fuzz --args='use_libfuzzer=true is_asan=true is_debug=false'
autoninja -C out/fuzz cloud_policy_validator_fuzzer components_unittests
out/fuzz/components_unittests --gtest_filter='CloudPolicyValidatorHardening*'
```

## Recomendación sobre el VRP
- H1, H2, H4 y H6 → reportar como *hardening* de baja severidad, o como CL directo en Gerrit.
- H3 → **investigar los llamadores** antes de reportar. Solo sería una vulnerabilidad real si existe una ruta donde se acepta la clave inicial o rotada sin `ValidateDomain`/`ValidateUser`.
