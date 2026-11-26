# Auditoría: llamadores de CloudPolicyValidator (seguimiento de H3)

Fuente: Chromium `main` (chromium.googlesource.com). Solo análisis estático.
**Resultado: no hay bug explotable confirmado.** H3 queda descartado como vulnerabilidad.

## Matriz de checks por llamador

| Store | Clave | Binding de identidad | Notas |
|---|---|---|---|
| `DeviceCloudPolicyStoreAsh::Store` | `ValidateSignatureAllowingRotation(key, domain)` | `ValidateAgainstCurrentPolicy` (DM token + device_id obligatorios) + device_id **o** dominio | Sólido |
| `DeviceCloudPolicyStoreAsh::InstallInitialPolicy` | `ValidateInitialKey(domain)` | `device_id` obligatorio; `ValidateDomain` **solo** si `!CanUseDeviceIdValidation()` | Ver H3 abajo |
| `UserCloudPolicyStoreAsh` | Inicial / rotación | `ValidateUser(account_id_)` | Sólido |
| `DesktopCloudPolicyStore` (UserCloudPolicyStore) | Caché: `ValidateCachedKey`+`ValidateSignature`; servidor: inicial/rotación | `ValidateUser` en servidor | La carga de caché siempre pasa una clave no nula (`make_unique<PolicySigningKey>`), así que siempre se valida la firma |
| `MachineLevelUserCloudPolicyStore` (CBCM) | Solo si `key` o `kAlwaysVerifyPolicyKey` | DM token + client id obligatorios | Sin firma solo en datos de servidor (TLS) o del proveedor externo (directorio de admin) |
| `ComponentCloudPolicyStore` | `ValidateSignature` | usuario + gaia + DM token + device_id | Sólido |
| `DeviceLocalAccountPolicyStore` | `ValidateSignature(device key)` | usuario + DM token + device_id | Sólido |

## H3 (owning_domain_ ignorado en la ruta nueva) — descartado
En `InstallInitialPolicy` del dispositivo, con `CanUseDeviceIdValidation()` verdadero no se comprueba el dominio,
y la ruta nueva de verificación de clave usa el dominio del `username` de la política, no el de install attributes.
Pero para explotarlo haría falta:
1. un `PublicKeyVerificationData` firmado por la **clave raíz de Google** (solo la emite el servidor DM), y
2. una política que lleve el `device_id` de este dispositivo.

Ambas cosas solo las controla el servidor DM. No hay atacante de red ni local que las produzca → no es una vulnerabilidad, como mucho hardening (comprobar `policy domain == install_attributes domain`).

## CBCM sin firma — descartado
`Validate()` omite firma si `key == nullptr` y el flag está desactivado. Las rutas con `key == nullptr`
son: política recién descargada (protegida por TLS + DM token) y caché del proveedor externo, que vive en un
directorio que solo escribe un administrador. Según el modelo de amenazas de Chrome, un atacante con admin local
está fuera de alcance del VRP.

## Conclusión
La capa de validación de políticas en la nube está bien diseñada: cada llamador combina clave + identidad.
No se encontró ningún camino para inyectar política, escapar de la gestión o des-enrolar sin comprometer
el servidor DM o la clave raíz.
