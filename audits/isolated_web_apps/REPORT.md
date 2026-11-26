# Auditoría: Isolated Web Apps (IWA): firma, confianza y rotación de claves

Fuente: Chromium `main`. Solo análisis estático. **No hay vulnerabilidad confirmada.**

## Archivos revisados
- `components/web_package/signed_web_bundles/signed_web_bundle_signature_verifier.cc`
- `components/web_package/signed_web_bundles/identity_validator.cc`
- `chrome/browser/web_applications/isolated_web_apps/isolated_web_app_trust_checker.cc`
- `chrome/browser/web_applications/isolated_web_apps/key_rotation_util.cc`
- `chrome/browser/web_applications/isolated_web_apps/update/isolated_web_app_update_manager.cc`
- `components/webapps/isolated_web_apps/key_distribution/iwa_key_distribution_info_provider.cc`

## Verificación de firma: correcta
- Se hace SHA‑512 del bundle desde `integrity_block_size` hasta el final del archivo, por bloques y con `CheckAdd` contra desbordamiento.
- Cada firma conocida de la pila debe verificar sobre `hash + integrity_block_cbor vacío + atributos`. Si una falla, se rechaza todo.
- Las firmas de tipo desconocido se saltan (`return true`). Es seguro porque el bloque de integridad exige al menos una firma conocida y válida, y `IdentityValidator` exige que el Web Bundle ID corresponda a una de las claves públicas.
- El parsing CBOR no fiable está en Rust (`signed_web_bundles/rust`), así que son improbables los bugs de memoria.

## Observaciones (no son vulnerabilidades por sí solas)

### O1: la revocación de claves no se aplica al cargar recursos
`IsResourceLoadingAllowed(profile, id, const WebApp&)` solo comprueba la blocklist y el modo dev. El comentario
del código lo reconoce: "The IWA is assumed to be trusted for as long as it remains installed".
`IsInstallationSigningKeyRevoked` solo se usa al instalar (`install_isolated_web_app_command.cc`) y al aplicar
una actualización (`isolated_web_app_apply_update_command.cc`).
→ Tras una rotación "dura" (clave comprometida), una IWA ya instalada con la clave antigua **sigue ejecutándose**
hasta que el gestor de actualizaciones encuentre un bundle firmado con la clave nueva. Si no lo hay, solo la
blocklist la detiene. Es una decisión de diseño documentada en el código, no un bypass. Como mucho se reportaría
como hardening: bloquear la carga si `IsInstallationSigningKeyRevoked`.

### O2: semánticas inconsistentes en rotación suave
- `IsInstallationSigningKeyRevoked` respeta `previous_key` (rotación suave).
- `GetIwasAffectedByRecentKeyRotation` y `IsUpdateRequiredByKeyRotation` solo miran `rotated_key`.
→ En rotación suave se fuerzan actualizaciones aunque la clave anterior siga siendo válida. Es un bug funcional, no de seguridad.

### O3: `kIsolatedWebAppBypassManagedAllowlist` (ChromeOS)
Desactiva la allowlist gestionada para instalar y actualizar por política. Está `DISABLED_BY_DEFAULT` y solo se
activa con `--enable-features`, es decir, con control local de la línea de comandos. Está fuera del modelo de
amenazas del VRP salvo que se demuestre que un usuario no administrador puede activarlo (p. ej. si está expuesto
en chrome://flags en un dispositivo gestionado). **A verificar**: que no aparezca en `about_flags.cc`.

## Dónde merece la pena seguir con IWA
1. **Fuzzing del parser Rust del bloque de integridad + `WebBundleParser`** (proceso utility). Comprobar primero
   qué fuzzers existen ya en ClusterFuzz para no duplicar.
2. **Permisos de `Controlled Frame` / `iwa_permissions_policy_cache`**: confusiones de partición de almacenamiento
   entre IWA y contenido embebido. Una fuga cross-origin se paga bien.
3. **`isolated-app://` y el throttle de navegación** (`isolated_web_app_throttle.cc`): navegaciones desde
   contenido web normal hacia orígenes IWA, o abuso de proxy mode.

## Navegación hacia orígenes IWA (`isolated-app://`): descartado

Hipótesis: el throttle de `chrome/` (`isolated_web_app_throttle.cc`) solo autoriza en `WillStartRequest` y no
sobrescribe `WillRedirectRequest`. Además, `content::IsSafeRedirectTarget` no incluye `isolated-app` entre los
esquemas inseguros. Por tanto, un redirect 302 desde `https://evil` hacia `isolated-app://<id>/` pasaría ambas capas.

Resultado: **bloqueado** por un segundo throttle en `content/browser/renderer_host/isolated_web_app_throttle.cc`:
- `WillRedirectRequest` recalcula `dest_origin_` y llama a `MaybeThrottleNavigationTransition`.
- Un WebContents que no es IWA y navega a un destino que requiere aislamiento de aplicación → `BLOCK_REQUEST`.
- `WillProcessResponse` vuelve a comprobar con la `SiteInstance` asignada (`BLOCK_RESPONSE`).
- Dentro de un WebContents IWA, `kBlockCrossIwaMainFrameNavigations` (ENABLED_BY_DEFAULT) bloquea las
  navegaciones del marco principal iniciadas desde marcos que no son de la app.
- En iframes, solo se acepta una navegación iniciada por la app cuando `GetRedirectChain().size() == 1`, así que
  un redirect no hereda la confianza de quien la inició.

Conclusión: la defensa en profundidad está bien diseñada y no hay bypass.
