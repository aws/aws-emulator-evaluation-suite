"""update-connector-more-than-two-secret-version-stages-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connector-more-than-two-secret-version-stages-rejected"
GROUP = "connector-secret-rotation"
SERVICES = ["secretsmanager", "transfer"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
# A staging label of the secret's own, so a refused list need not hold AWSPENDING.
_CUSTOM = "STANDBY"
_TOO_LONG = ("ValidationException",
             "1 validation error detected: Value at "
             "'sftpConfig.orderedUserSecretVersionStages' failed to satisfy constraint: "
             "Member must have length less than or equal to 2")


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
    """A secret whose first version is AWSPREVIOUS and the custom STANDBY, its second AWSCURRENT."""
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
    sm.update_secret_version_stage(SecretId=arn, VersionStage=_CUSTOM,
                                   MoveToVersionId=created["VersionId"])
    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert sorted(stages.get(created["VersionId"], [])) == ["AWSPREVIOUS", _CUSTOM] and stages.get(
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
    """UpdateConnector accepts two OrderedUserSecretVersionStages and refuses three, the fixed
    per-connector maximum, whatever the labels: three of the secret's own labels are refused as
    one with AWSPENDING is, while two holding the custom label are accepted.

    Reference: https://docs.aws.amazon.com/transfer/latest/userguide/scale-and-limits-sftp-connector.html
    """
    tf = ctx.client("transfer")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")

    secret_arn = _two_version_secret(ctx, sm)
    connector_id = _connector(ctx, tf, iam, secret_arn)

    tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSCURRENT", "AWSPREVIOUS"]})
    at_limit = _stages(tf, connector_id)
    assert at_limit == ["AWSCURRENT", "AWSPREVIOUS"], (
        f"a two-stage list was stored as {at_limit!r}")

    got = _refusal(lambda: tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSCURRENT", "AWSPREVIOUS", "AWSPENDING"]}))
    assert got == _TOO_LONG, f"a three-stage list ending in AWSPENDING was answered {got!r}"
    after_pending = _stages(tf, connector_id)
    assert after_pending == at_limit, (
        f"the refused update changed the stage list to {after_pending!r}")

    tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": [_CUSTOM, "AWSCURRENT"]})
    custom_pair = _stages(tf, connector_id)
    assert custom_pair == [_CUSTOM, "AWSCURRENT"], (
        f"a two-stage list led by the custom label was stored as {custom_pair!r}")

    got = _refusal(lambda: tf.update_connector(ConnectorId=connector_id, SftpConfig={
        "OrderedUserSecretVersionStages": ["AWSCURRENT", "AWSPREVIOUS", _CUSTOM]}))
    assert got == _TOO_LONG, f"three of the secret's own labels were answered {got!r}"

    after = _stages(tf, connector_id)
    assert after == custom_pair, f"the refused update changed the stage list to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
