"""delete-cloud-connector-unknown-id-rejected."""
from __future__ import annotations

import json
import time
import uuid

from behavioral_harness import tags

CHECK = "delete-cloud-connector-unknown-id-rejected"
GROUP = "overly-permissive"
SERVICES = ["ssm"]

_NOT_FOUND = "CloudConnector not found for account."


# sweep:never — sends CreateCloudConnector an Azure tenant and application the run does not own; AWS refuses the call before it reaches Azure, but the request still names them
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateCloudConnector with an unresolvable Config connector fails with the exact web-identity-token
    ValidationException, and DeleteCloudConnector and GetCloudConnector on an unknown id fail with
    ResourceNotFoundException "CloudConnector not found for account." with the listing unchanged."""
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    iam = ctx.client("iam")
    account_id = sts.get_caller_identity()["Account"]

    # Positive control: real per-request validation, not a blanket rejection.
    role_arn = _create_ssm_trust_role(ctx, iam)
    connector_arn = (
        f"arn:aws:config:{ctx.region}:{account_id}:connector/"
        f"{ctx.unique_name('sim2real-cfgconn-')}"
    )
    create_code, create_message = _error(
        lambda: _retry_on_role_propagation(
            lambda: ssm.create_cloud_connector(
                DisplayName=ctx.unique_name("sim2real-ssmcc-"),
                RoleArn=role_arn,
                ConfigConnectorArn=connector_arn,
                Configuration={
                    "AzureConfiguration": {
                        "TenantId": str(uuid.uuid4()),
                        "ApplicationId": str(uuid.uuid4()),
                    }
                },
            )
        )
    )
    assert create_code == "ValidationException", f"unexpected code: {create_code}"
    assert create_message == (
        "Unable to obtain an AWS web identity token for cross-cloud federation. Please verify "
        "the cloud connector's AWS IAM role is permitted to call sts:GetWebIdentityToken."
    ), f"CreateCloudConnector message: {create_message!r}"

    fake_id = str(uuid.uuid4())

    before = ssm.list_cloud_connectors()
    assert "CloudConnectors" in before
    before_ids = {c["CloudConnectorId"] for c in before["CloudConnectors"]}
    assert fake_id not in before_ids

    code, message = _error(lambda: ssm.delete_cloud_connector(CloudConnectorId=fake_id))
    assert code == "ResourceNotFoundException", f"unexpected code: {code}"
    assert message == _NOT_FOUND, f"DeleteCloudConnector message: {message!r}"

    # Effect absent: the id still doesn't exist / isn't retrievable, and the list is unchanged.
    get_code, get_message = _error(lambda: ssm.get_cloud_connector(CloudConnectorId=fake_id))
    assert get_code == "ResourceNotFoundException", f"unexpected code: {get_code}"
    assert get_message == _NOT_FOUND, f"GetCloudConnector message: {get_message!r}"

    after = ssm.list_cloud_connectors()
    after_ids = {c["CloudConnectorId"] for c in after["CloudConnectors"]}
    assert after_ids == before_ids


def _error(fn):
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, call unexpectedly succeeded: {result!r}")


def _create_ssm_trust_role(ctx, iam) -> str:
    from botocore.exceptions import ClientError

    role_name = ctx.unique_name("sim2real-ssmcc-role-")[:64]
    trust_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "ssm.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=trust_policy)
    role_arn = role["Role"]["Arn"]

    def _cleanup():
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup)
    return role_arn


def _retry_on_role_propagation(fn, timeout_s: float = 45.0, interval_s: float = 3.0):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return fn()
        except ClientError as err:
            msg = err.response["Error"].get("Message", "")
            if "nonexistent role" in msg.lower():
                last_err = err
                time.sleep(interval_s)
                continue
            raise
    raise last_err


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
