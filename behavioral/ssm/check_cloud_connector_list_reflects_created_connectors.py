"""cloud-connector-list-reflects-created-connectors."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "cloud-connector-list-reflects-created-connectors"
GROUP = "state-machine"
SERVICES = ["ssm"]

_NO_WEB_IDENTITY_TOKEN = (
    "Unable to obtain an AWS web identity token for cross-cloud federation. Please verify the "
    "cloud connector's AWS IAM role is permitted to call sts:GetWebIdentityToken."
)


# sweep:never — sends CreateCloudConnector an Azure tenant and application the run does not own.
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateCloudConnector with a role lacking sts:GetWebIdentityToken fails with
    ValidationException and the exact web-identity-token message, and ListCloudConnectors returns
    the same connector ids before and after."""
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    iam = ctx.client("iam")
    account_id = sts.get_caller_identity()["Account"]

    before_ids = _list_all_connector_ids(ssm)

    _, role_arn = _create_ssm_trust_role(ctx, iam, "sim2real-cc-role-")
    unverifiable_connector_arn = (
        f"arn:aws:config:{ctx.region}:{account_id}:connector/azure/{_uuid()}"
    )
    configuration = {
        "AzureConfiguration": {
            "TenantId": _uuid(),
            "ApplicationId": _uuid(),
            "Targets": {"Subscriptions": [{"Id": _uuid()}]},
        }
    }
    code, message = _reject_create(
        ssm,
        lambda: _retry_on_role_propagation(
            lambda: ssm.create_cloud_connector(
                DisplayName=ctx.unique_name("sim2real-cc-list-"),
                RoleArn=role_arn,
                ConfigConnectorArn=unverifiable_connector_arn,
                Configuration=configuration,
            )
        ),
    )
    assert code == "ValidationException", (
        f"expected ValidationException for a ConfigConnectorArn naming no real AWS Config "
        f"connector, got {code!r}: {message!r}"
    )
    # The role trusts ssm but carries no sts:GetWebIdentityToken permission, so the create is
    # refused at the federation step rather than for a shape/pattern mismatch.
    assert message == _NO_WEB_IDENTITY_TOKEN, (
        f"expected the web-identity-token refusal {_NO_WEB_IDENTITY_TOKEN!r}, got {message!r}"
    )

    after_ids = _list_all_connector_ids(ssm)
    assert after_ids == before_ids, (
        f"a rejected CreateCloudConnector must leave ListCloudConnectors unchanged: "
        f"before={before_ids!r} after={after_ids!r}"
    )


def _uuid():
    import uuid

    return str(uuid.uuid4())


def _reject_create(ssm, fn):
    """Call fn() (a CreateCloudConnector attempt expected to be refused). An unexpected SUCCESS is
    the strongest signal an over-permissive target can give."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as err:
        error = err.response["Error"]
        return error["Code"], error.get("Message", "")
    connector_id = result.get("CloudConnectorId")
    if connector_id:
        try:
            ssm.delete_cloud_connector(CloudConnectorId=connector_id)
        except ClientError:
            pass
    raise AssertionError(
        "expected CreateCloudConnector to reject a ConfigConnectorArn naming no real AWS "
        f"Config connector, but it SUCCEEDED and returned {result!r} "
        f"(CloudConnectorId={connector_id!r})"
    )


def _list_all_connector_ids(ssm):
    ids = set()
    next_token = None
    for _ in range(200):
        kwargs = {"MaxResults": 10}
        if next_token:
            kwargs["NextToken"] = next_token
        page = ssm.list_cloud_connectors(**kwargs)
        for item in page.get("CloudConnectors", []):
            ids.add(item["CloudConnectorId"])
        next_token = page.get("NextToken")
        if not next_token:
            break
    return ids


def _create_ssm_trust_role(ctx, iam, name_prefix):
    import json

    role_name = ctx.unique_name(name_prefix)[:64]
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
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust_policy,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: _safe_delete_role(iam, role_name))
    return role_name, role_arn


def _safe_delete_role(iam, role_name):
    from botocore.exceptions import ClientError

    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _retry_on_role_propagation(fn, timeout_s=45.0, interval_s=3.0):
    import time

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

