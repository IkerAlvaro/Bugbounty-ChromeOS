// Esqueleto de tests de endurecimiento para CloudPolicyValidator.
// Ubicación prevista: components/policy/core/common/cloud/
// Basado en la infraestructura existente de cloud_policy_validator_unittest.cc.

#include "components/policy/core/common/cloud/cloud_policy_validator.h"

#include "base/test/task_environment.h"
#include "components/policy/core/common/cloud/test/policy_builder.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace em = enterprise_management;

namespace policy {
namespace {

class CloudPolicyValidatorHardeningTest : public testing::Test {
 protected:
  CloudPolicyValidatorBase::Status Validate(
      std::unique_ptr<em::PolicyFetchResponse> response,
      base::OnceCallback<void(UserCloudPolicyValidator*)> configure) {
    auto validator = std::make_unique<UserCloudPolicyValidator>(
        std::move(response), task_environment_.GetMainThreadTaskRunner());
    std::move(configure).Run(validator.get());
    validator->RunValidation();
    return validator->status();
  }

  base::test::TaskEnvironment task_environment_;
  UserPolicyBuilder builder_;
};

// H1: quitar policy_data_signature_type fuerza SHA1 sin invalidar la firma
// (el campo no está firmado). Documenta el comportamiento actual.
TEST_F(CloudPolicyValidatorHardeningTest, SignatureTypeIsNotAuthenticated) {
  builder_.Build();  // Firmado con SHA1 por defecto en PolicyBuilder.
  auto response = builder_.GetCopy();
  response->set_policy_data_signature_type(
      em::PolicyFetchRequest::SHA256_RSA);
  // Cambiar el tipo debe invalidar (firma real SHA1) -> BAD_SIGNATURE.
  EXPECT_EQ(CloudPolicyValidatorBase::VALIDATION_BAD_SIGNATURE,
            Validate(std::move(response),
                     base::BindOnce([](UserCloudPolicyValidator* v) {
                       v->ValidateSignature(
                           PolicyBuilder::GetPublicTestKeyAsString());
                     })));
  // Hardening esperado tras el parche: rechazar SHA1 cuando se exige SHA256.
}

// H5: gaia_id presente pero vacío y sin username.
TEST_F(CloudPolicyValidatorHardeningTest, EmptyGaiaIdWithoutUsername) {
  builder_.policy_data().clear_username();
  builder_.policy_data().set_gaia_id("");
  builder_.Build();
  EXPECT_EQ(CloudPolicyValidatorBase::VALIDATION_BAD_USER,
            Validate(builder_.GetCopy(),
                     base::BindOnce([](UserCloudPolicyValidator* v) {
                       v->ValidateUsername(PolicyBuilder::kFakeUsername);
                     })));
}

// H2: sin username, ExtractDomainFromPolicy() == "" ; la ruta nueva no debe
// aceptar PublicKeyVerificationData con domain vacío.
TEST_F(CloudPolicyValidatorHardeningTest, EmptyDomainRejectedInKeyVerification) {
  builder_.policy_data().clear_username();
  builder_.policy_data().set_gaia_id("12345");
  builder_.Build();
  // Requiere firmar PublicKeyVerificationData{domain=""} con la clave de
  // verificación de test (PolicyBuilder::GetTestSigningKey / overrides).
  // Resultado esperado tras el parche: VALIDATION_BAD_KEY_VERIFICATION_SIGNATURE.
  GTEST_SKIP() << "Completar con firma de test de dominio vacío";
}

// H4: variantes no canónicas de dominios bloqueados (solo branded builds).
TEST_F(CloudPolicyValidatorHardeningTest, BlockedDomainNormalization) {
  GTEST_SKIP() << "Probar 'Blocked.Example.', ' blocked.example' etc. en "
                  "build GOOGLE_CHROME_BRANDING contra CheckCachedKey";
}

}  // namespace
}  // namespace policy
