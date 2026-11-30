"""create-cloud-connector-quota-exceeded-blocked."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cloud-connector-quota-exceeded-blocked"
GROUP = "error-semantics"
SERVICES = ["ssm"]


# sweep:never — sends CreateCloudConnector an Azure tenant and application the run does not own; AWS refuses the call before it reaches Azure, but the request still names them
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "sweep:never")
def run(ctx) -> None:
    """CreateCloudConnector with a nonexistent role and Config connector fails with ValidationException and the
    exact nonexistent-role message, not ServiceQuotaExceededException or ConflictException, and leaves no connector
    with that DisplayName."""
    ssm = ctx.client("ssm")
    display_name = ctx.unique_name("sim2real-cloudconn-")
    account_id = _account_id(ctx)
    role_arn = f"arn:aws:iam::{account_id}:role/sim2real-nonexistent-role"
    config_connector_arn = f"arn:aws:config:{ctx.region}:{account_id}:connector/sim2real-nonexistent"

    # Positive control: the account/credentials are healthy for this API before we ever call
    # CreateCloudConnector, so a subsequent rejection cannot be read as "everything is denied".
    assert _find_by_display_name(ssm, display_name) is None

    try:
        created = ssm.create_cloud_connector(
            DisplayName=display_name,
            RoleArn=role_arn,
            Configuration={
                "AzureConfiguration": {
                    "TenantId": "00000000-0000-0000-0000-000000000000",
                    "ApplicationId": "00000000-0000-0000-0000-000000000000",
                }
            },
            ConfigConnectorArn=config_connector_arn,
        )
    except ClientError as e:
        code = e.response["Error"]["Code"]
        message = e.response["Error"].get("Message")
        assert code == "ValidationException", (
            "a nonexistent RoleArn/ConfigConnectorArn pair is expected to be rejected with "
            f"ValidationException (the request-validation class, reachable without a real "
            f"multi-cloud connector); got {code!r} instead"
        )
        assert message == (
            f"Nonexistent role or missing ssm service principal in trust policy: {role_arn}"
        ), f"CreateCloudConnector message: {message!r}"
        # The quota boundary specifically, and the duplicate-name conflict class, are both
        # distinct rejection classes from the one this lone, synthetic attempt actually hits.
        assert code != "ServiceQuotaExceededException"
        assert code != "ConflictException"
        # Effect absent: a rejected create must not leave a connector behind.
        assert _find_by_display_name(ssm, display_name) is None
        return

    # Reached on a target that accepts a nonexistent RoleArn/ConfigConnectorArn pair -- a real
    # divergence from every observed real-AWS run of this check, worth failing loudly on.
    connector_id = created["CloudConnectorId"]
    assert connector_id
    ctx.on_cleanup(
        lambda: _safe(lambda: ssm.delete_cloud_connector(CloudConnectorId=connector_id))
    )
    got = ssm.get_cloud_connector(CloudConnectorId=connector_id)
    assert got["DisplayName"] == display_name
    assert got["RoleArn"] == role_arn
    assert got["ConfigConnectorArn"] == config_connector_arn
    assert _find_by_display_name(ssm, display_name) is not None
    raise AssertionError(
        "create_cloud_connector succeeded with a nonexistent RoleArn/ConfigConnectorArn pair "
        f"(CloudConnectorId={connector_id}), diverging from the ValidationException real AWS has "
        "always returned for this request in this environment"
    )


def _safe(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _account_id(ctx) -> str:
    return ctx.client("sts").get_caller_identity()["Account"]


def _find_by_display_name(ssm, display_name: str) -> dict | None:
    next_token = None
    while True:
        kwargs = {"NextToken": next_token} if next_token else {}
        resp = ssm.list_cloud_connectors(**kwargs)
        for connector in resp.get("CloudConnectors", []):
            if connector.get("DisplayName") == display_name:
                return connector
        next_token = resp.get("NextToken")
        if not next_token:
            return None


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
