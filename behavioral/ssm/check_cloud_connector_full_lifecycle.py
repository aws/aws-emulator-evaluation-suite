"""cloud-connector-full-lifecycle."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloud-connector-full-lifecycle"
GROUP = "state-machine"
SERVICES = ["ssm"]

_NONEXISTENT_ROLE = "Nonexistent role or missing ssm service principal in trust policy: "
_AZURE_CREDENTIALS = (
    "Unable to create Azure credentials. Please verify the Azure tenant ID, application ID, "
    "and federated identity credential configuration are correct."
)
_FEDERATION_DISABLED = (
    "Outbound web identity federation is disabled for this AWS account. Enable it to use "
    "cross-cloud authentication with Azure."
)


# sweep:never — needs an Azure application the run owns, with a federated identity credential that trusts the recording account's AWS issuer (the SSM cloud connector Azure prerequisites); without one, CreateCloudConnector reaches Azure and fails there
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateCloudConnector fails with ValidationException "Nonexistent role ..." for a never-created role and, with
    a permitted role, with the exact federation-disabled or Azure-credentials message matching the account's
    federation setting; the refused connector is never listed."""
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    account_id = sts.get_caller_identity()["Account"]

    # The RoleArn must reference a real IAM role with a trust policy that allows
    # the ssm service principal to assume it, AND a permission policy -- a role
    # with only the trust policy is rejected as unable to obtain an
    # authentication token (an admin-permissioned role clears this gate and
    # reaches the federation/tenant gates below).
    role_name = ctx.unique_name("sim2real-ssmcc-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ssm.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    admin_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=admin_policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=admin_policy_arn))

    config_connector_arn = (
        f"arn:aws:config:{ctx.region}:{account_id}:connector/"
        f"{ctx.unique_name('sim2real-cfg-connector-')}"
    )
    configuration = {
        "AzureConfiguration": {
            "TenantId": "11111111-1111-1111-1111-111111111111",
            "ApplicationId": "22222222-2222-2222-2222-222222222222",
            "Targets": {"Subscriptions": [{"Id": "33333333-3333-3333-3333-333333333333"}]},
        }
    }

    # --- positive control -------------------------------------------------
    bogus_role_arn = f"arn:aws:iam::{account_id}:role/{ctx.unique_name('sim2real-nonexistent-role-')}"
    bogus_code, bogus_message = _create_cloud_connector_expecting_refusal(
        ssm, ctx.unique_name("sim2real-probe-"), bogus_role_arn, configuration, config_connector_arn
    )
    assert bogus_code == "ValidationException", (bogus_code, bogus_message)
    assert bogus_message == _NONEXISTENT_ROLE + bogus_role_arn, bogus_message

    # --- the contract -------------------------------------------------------
    federation_enabled = _federation_enabled(iam)
    display_name = ctx.unique_name("sim2real-cloud-connector-")
    code, message = _create_cloud_connector_with_retry(
        ssm, display_name, role_arn, configuration, config_connector_arn
    )
    assert code == "ValidationException", (code, message)
    expected = _AZURE_CREDENTIALS if federation_enabled else _FEDERATION_DISABLED
    assert message == expected, (expected, message)

    listed_names = set()
    next_token = None
    for _ in range(50):
        kwargs = {"NextToken": next_token} if next_token else {}
        page = ssm.list_cloud_connectors(**kwargs)
        listed_names.update(c["DisplayName"] for c in page.get("CloudConnectors", []))
        next_token = page.get("NextToken")
        if not next_token:
            break
    assert display_name not in listed_names, "refused CreateCloudConnector still produced a listed connector"


def _create_cloud_connector_expecting_refusal(
    ssm, display_name: str, role_arn: str, configuration: dict, config_connector_arn: str
) -> tuple[str, str]:
    try:
        ssm.create_cloud_connector(
            DisplayName=display_name,
            RoleArn=role_arn,
            Configuration=configuration,
            ConfigConnectorArn=config_connector_arn,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("CreateCloudConnector unexpectedly succeeded with a nonexistent role")


def _create_cloud_connector_with_retry(
    ssm, display_name: str, role_arn: str, configuration: dict, config_connector_arn: str, attempts: int = 12
) -> tuple[str, str]:
    """IAM roles (and their attached policies) are eventually consistent: a
    just-created role may not yet be visible to the SSM control plane, which
    surfaces as a ValidationException complaining about a "Nonexistent role or
    missing ssm service principal" -- the same message the positive control
    gets permanently. Retry until propagation settles on the real, stable
    refusal (federation-disabled or Azure-credentials), then return it."""
    last_exc = None
    for i in range(attempts):
        try:
            ssm.create_cloud_connector(
                DisplayName=display_name,
                RoleArn=role_arn,
                Configuration=configuration,
                ConfigConnectorArn=config_connector_arn,
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message", "")
            transient = code == "ValidationException" and (
                "nonexistent role" in message.lower() or "required permissions" in message.lower()
            )
            if not transient or i == attempts - 1:
                return code, message
            last_exc = exc
            time.sleep(3.0)
        else:
            raise AssertionError(
                "CreateCloudConnector unexpectedly succeeded against a fabricated Azure tenant"
            )
    raise last_exc


def _federation_enabled(iam) -> bool:
    try:
        iam.get_outbound_web_identity_federation_info()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FeatureDisabled":
            return False
        raise
    return True


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
