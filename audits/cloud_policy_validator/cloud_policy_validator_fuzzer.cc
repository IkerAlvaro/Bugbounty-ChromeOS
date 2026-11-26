// libFuzzer para CloudPolicyValidator::RunValidation con entradas protobuf.
// Build: use_libfuzzer=true is_asan=true. Añadir target fuzzer_test() en
// components/policy/core/common/BUILD.gn con deps a :test_support.

#include <stddef.h>
#include <stdint.h>

#include "base/at_exit.h"
#include "base/command_line.h"
#include "base/task/sequenced_task_runner.h"
#include "base/test/task_environment.h"
#include "components/policy/core/common/cloud/cloud_policy_validator.h"
#include "components/policy/core/common/cloud/test/policy_builder.h"
#include "components/policy/proto/device_management_backend.pb.h"

namespace em = enterprise_management;

struct Env {
  Env() {
    base::CommandLine::Init(0, nullptr);
  }
  base::AtExitManager at_exit;
  base::test::TaskEnvironment task_env;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static Env* env = new Env();
  auto response = std::make_unique<em::PolicyFetchResponse>();
  if (!response->ParseFromArray(data, size)) {
    return 0;
  }
  auto validator = std::make_unique<policy::UserCloudPolicyValidator>(
      std::move(response), env->task_env.GetMainThreadTaskRunner());
  // Activar todas las comprobaciones para maximizar cobertura.
  validator->ValidateSignatureAllowingRotation(
      policy::PolicyBuilder::GetPublicTestKeyAsString(),
      policy::PolicyBuilder::kFakeDomain);
  validator->ValidateUsername(policy::PolicyBuilder::kFakeUsername);
  validator->ValidateDomain(policy::PolicyBuilder::kFakeDomain);
  validator->ValidatePolicyType(policy::dm_protocol::kChromeUserPolicyType);
  validator->ValidateDMToken("", policy::CloudPolicyValidatorBase::DM_TOKEN_NOT_REQUIRED);
  validator->ValidateDeviceId("", policy::CloudPolicyValidatorBase::DEVICE_ID_NOT_REQUIRED);
  validator->ValidatePayload();
  validator->RunValidation();
  (void)validator->GetValidationResult();  // Ejercita I1 tras validar.
  return 0;
}
