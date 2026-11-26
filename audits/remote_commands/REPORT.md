# Auditoría: Remote Commands firmados (powerwash / wipe remoto)

> Revisión estática sobre fuente real de Chromium `main` (traído de chromium.googlesource.com).
> **Estado: NO hay vulnerabilidad severa confirmada.** La superficie está bien defendida.
> Lo de abajo son datos verificados en el código + una hipótesis que solo se cierra en dispositivo.

## Cadena de confianza (verificada en código)

`RemoteCommandsService::VerifyAndEnqueueSignedCommand`
(`components/policy/core/common/remote_commands/remote_commands_service.cc`):

1. `VerifySignature(signed_command.data(), store_->policy_signature_public_key(), signature, SHA256_RSA)`.
   - El tipo de firma es `static constexpr ... SHA256_RSA` (`remote_commands_service.h`): **no manipulable** (no aplica el downgrade SHA1 del cloud_policy_validator).
   - Clave = clave de política **por dispositivo**.
2. `signed_command.data()` se parsea como `PolicyData`; se exige `policy_type == kChromeRemoteCommandPolicyType`.
3. `policy_value` se parsea como `RemoteCommand`.
4. **Binding de dispositivo**: `store_->policy()->device_id() == command.target_device_id()`.
5. Dedup: `std::ranges::contains(fetched_command_ids_, command.command_id())`.

Ejecución del borrado: `DeviceCommandRemotePowerwashJob::RunImpl` →
`SessionManagerClient::StartRemoteDeviceWipe(signed_command)` (daemon de sistema, re-verifica firma).

## Datos reales relevantes

| Hecho | Fuente | Implicación |
|---|---|---|
| Powerwash caduca a los **5 años** | `kRemotePowerwashCommandExpirationTime = base::Days(5*365)` | Ventana de replay enorme |
| `DEVICE_WIPE_USERS` también sobrescribe `IsExpired` | `device_command_wipe_users_job.cc` | Revisar su constante |
| Anti-replay **solo en memoria** | `TODO` en `OnJobFinished`; `fetched_command_ids_` es un deque en RAM | Se pierde al reiniciar |
| Binding por `target_device_id` + clave por dispositivo | `VerifyAndEnqueueSignedCommand` | **Replay acotado a tu propio dispositivo → no escala** |

## Por qué NO es (todavía) un bug

Para forjar un comando hace falta la clave privada de política del dispositivo. Para re-reproducir uno
capturado, el `target_device_id` debe coincidir con el dispositivo objetivo, así que solo puedes
re-reproducir contra el mismo dispositivo al que el admin ya se lo mandó. Eso no es escalada de privilegio.

## Pista a verificar (único camino hacia severidad)

**Límite Chrome → session_manager.** La validación de `target_device_id` y de frescura ocurre en Chrome
(navegador), pero el borrado lo ejecuta `session_manager` (`platform2/login_manager`, NO en chromium/src),
al que se le pasa el `SignedData` crudo. Preguntas abiertas que **solo se pueden responder en un dispositivo
de test (modo dev / imagen de test) o leyendo platform2**:

1. ¿`session_manager` valida `target_device_id` de forma independiente, o confía en el check de Chrome?
2. ¿Valida antigüedad/frescura, o solo la firma?
3. ¿La clave de verificación en el daemon es estrictamente la del dispositivo, sin reuso entre dispositivos?

Si (1) o (2) fallan, y existe cualquier vía para alimentar al daemon un `SignedData` capturado, habría un
cruce de límite reportable. **Sin PoC en dispositivo, esto es una hipótesis, no un hallazgo.**

## Cómo verificar (dispositivo de test, autorizado)

- Imagen de test de ChromeOS (dev mode), un dispositivo propio enrolado en un dominio de prueba.
- Capturar un `SignedData` de powerwash legítimo emitido por el servidor DM de prueba.
- Reiniciar (limpiar `fetched_command_ids_`) y observar si el comando se vuelve a ejecutar → confirma replay local.
- Inspeccionar `platform2/login_manager` (`DeviceLocalAccountPolicy*` / `StartRemoteDeviceWipe`) para (1)-(3).
- NO probar contra dispositivos de terceros ni dominios que no controles.

## Veredicto VRP
No enviar nada hasta tener PoC reproducible del cruce Chrome→session_manager. Un informe de "replay de 5 años"
sin demostrar escalada se cierra como intended behavior.
