"""update-connector-duplicate-secret-version-stages-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connector-duplicate-secret-version-stages-rejected"
GROUP = "connector-secret-rotation"
SERVICES = ["secretsmanager", "transfer"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _after_iam(fn, *, tries: int = 10):
    """Call ``fn`` until a just-created role becomes usable by Transfer Family (bounded)."""
    for attempt in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "InvalidRequestException"):
                raise
            if attempt == tries - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _two_version_secret(ctx, sm) -> str:
    """A secret whose first version is AWSPREVIOUS and second AWSCURRENT."""
    created = sm.create_secret(
        Name=f"aws/transfer/{ctx.unique_name('sim2real-xsvc-stages-')}",
        SecretString=json.dumps({"Username": "jane-doe", "Password": "first-value"}),
        Tags=_TAGS)
    arn = created["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))
    second = sm.put_secret_value(
        SecretId=arn, SecretString=json.dumps({"Username": "jane-doe", "Password": "second-value"}))
    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert stages.get(created["VersionId"]) == ["AWSPREVIOUS"] and stages.get(
        second["VersionId"]) == ["AWSCURRENT"], f"unexpected staging labels {sorted(stages.values())!r}"
    return arn


def _connector(ctx, tf, iam, secret_arn: str) -> str:
    """An SFTP connector reading ``secret_arn``; its documentation-domain URL is never dialed."""
    role = ctx.unique_name("sim2real-xsvc-stgrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "transfer.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="inline"),
                             "NoSuchEntity"))
    host = ctx.unique_name("sim2real-stages").lower()
    connector_id = _after_iam(lambda: tf.create_connector(
        Url=f"sftp://{host}.example.com", AccessRole=role_arn,
        SftpConfig={"UserSecretId": secret_arn}, Tags=_TAGS))["ConnectorId"]
    ctx.on_cleanup(_teardown(lambda: tf.delete_connector(ConnectorId=connector_id),
                             "ResourceNotFoundException"))
    return connector_id


def _stages(tf, connector_id: str):
    return tf.describe_connector(
        ConnectorId=connector_id)["Connector"]["SftpConfig"].get("OrderedUserSecretVersionStages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConnector refuses an OrderedUserSecretVersionStages list naming one staging label twice
    and keeps the stage list it had, while the same two labels in distinct order are accepted.

    Reference: https://docs.aws.amazon.com/transfer/latest/userguide/manage-sftp-connectors.html
    """
    tf = ctx.client("transfer")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")

    secret_arn = _two_version_secret(ctx, sm)
    connector_id = _connector(ctx, tf, iam, secret_arn)

    tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSPREVIOUS", "AWSCURRENT"]})
    accepted = _stages(tf, connector_id)
    assert accepted == ["AWSPREVIOUS", "AWSCURRENT"], (
        f"two distinct labels were stored as {accepted!r}, expected that order kept")

    got = _refusal(lambda: tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSPREVIOUS", "AWSPREVIOUS"]}))
    assert got == ("InvalidRequestException",
                   "OrderedUserSecretVersionStages must not contain duplicate values"), (
        f"a repeated staging label was answered {got!r}")

    after = _stages(tf, connector_id)
    assert after == accepted, f"the refused update changed the stage list to {after!r}"

    tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSPREVIOUS"]})
    single = _stages(tf, connector_id)
    assert single == ["AWSPREVIOUS"], (
        f"the label given once was stored as {single!r}, expected ['AWSPREVIOUS']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
