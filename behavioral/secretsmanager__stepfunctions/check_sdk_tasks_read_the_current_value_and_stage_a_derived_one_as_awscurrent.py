"""sdk-tasks-read-the-current-value-and-stage-a-derived-one-as-awscurrent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-tasks-read-the-current-value-and-stage-a-derived-one-as-awscurrent"
GROUP = "sdk-integration"
SERVICES = ["secretsmanager", "stepfunctions"]

_GET = "arn:aws:states:::aws-sdk:secretsmanager:getSecretValue"
_PUT = "arn:aws:states:::aws-sdk:secretsmanager:putSecretValue"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# A deleted state machine stays DELETING for a minute or more before it stops describing.
_GONE_WAIT_S = 420


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _definition() -> str:
    """Read AWSCURRENT, then write '<old>|<suffix>' as a new version, built by States.Format."""
    return json.dumps({
        "StartAt": "ReadCurrent",
        "States": {
            "ReadCurrent": {
                "Type": "Task",
                "Resource": _GET,
                "Parameters": {"SecretId.$": "$.secret"},
                "ResultSelector": {"value.$": "$.SecretString", "version.$": "$.VersionId"},
                "ResultPath": "$.read",
                "Next": "StageDerived",
            },
            "StageDerived": {
                "Type": "Task",
                "Resource": _PUT,
                "Parameters": {
                    "SecretId.$": "$.secret",
                    "SecretString.$": "States.Format('{}|{}', $.read.value, $.suffix)",
                },
                "ResultSelector": {"version.$": "$.VersionId", "stages.$": "$.VersionStages"},
                "ResultPath": "$.write",
                "End": True,
            },
        },
    })


def _make_role(ctx, iam, name: str, secret_arn: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="secret-read-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"],
            "Resource": secret_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="secret-read-write"),
        "NoSuchEntity"))
    return arn


def _delete_machine(sfn, arn: str) -> None:
    """Delete the state machine and poll until it no longer describes, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_WAIT_S
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine still described {_GONE_WAIT_S} s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _create_machine(ctx, sfn, name: str, role_arn: str) -> str:
    """Create the express machine, waiting out the new role's trust propagation."""
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=_definition(), roleArn=role_arn, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
            continue
        ctx.on_cleanup(_teardown(lambda: _delete_machine(sfn, arn), "StateMachineDoesNotExist"))
        return arn
    raise AssertionError("unreachable")


def _run_sync(sfn, machine: str, payload: dict) -> dict:
    """StartSyncExecution, re-run only while the role's permissions have not yet propagated."""
    for attempt in range(8):
        out = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(payload))
        if out["status"] == "SUCCEEDED":
            return out
        if "not authorized" not in (out.get("cause") or "") or attempt == 7:
            return out
        time.sleep(min(2 ** attempt, 10))  # IAM propagation exposes nothing to poll
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An express workflow's SDK tasks read AWSCURRENT and write a value derived from it; Secrets
    Manager then serves the derived value as AWSCURRENT and the original as AWSPREVIOUS.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    sm = ctx.client("secretsmanager")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-smsfn-")
    original = f"seed-{base[-8:]}"
    suffix = f"next-{base[-6:]}"

    created = sm.create_secret(
        Name=base, SecretString=original, Tags=[{"Key": "sim2real", "Value": CHECK}])
    secret_arn = created["ARN"]
    assert _UUID.fullmatch(created["VersionId"]), (
        f"CreateSecret returned VersionId {created['VersionId']!r}, not a UUID")
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    role_arn = _make_role(ctx, iam, base, secret_arn)
    machine = _create_machine(ctx, sfn, base, role_arn)

    result = _run_sync(sfn, machine, {"secret": secret_arn, "suffix": suffix})
    assert result["status"] == "SUCCEEDED", (
        f"execution ended {result['status']!r}: error={result.get('error')!r} "
        f"cause={result.get('cause')!r}")
    output = json.loads(result["output"])

    assert output["read"]["value"] == original, (
        f"the read task returned {output['read']['value']!r}, expected {original!r}")
    assert output["read"]["version"] == created["VersionId"], (
        "the read task's VersionId is not the version CreateSecret returned: "
        f"{output['read']['version']!r} vs {created['VersionId']!r}")
    assert output["write"]["stages"] == ["AWSCURRENT"], (
        f"the write task's VersionStages were {output['write']['stages']!r}, expected ['AWSCURRENT']")
    new_version = output["write"]["version"]
    assert _UUID.fullmatch(new_version), (
        f"the write task returned VersionId {new_version!r}, not a UUID")
    assert new_version != created["VersionId"], "the write task reused the original VersionId"

    current = sm.get_secret_value(SecretId=secret_arn)
    expected = f"{original}|{suffix}"
    assert current["SecretString"] == expected, (
        f"AWSCURRENT is {current['SecretString']!r}, expected the derived {expected!r}")
    assert current["VersionId"] == new_version, (
        f"AWSCURRENT is version {current['VersionId']!r}, not the written {new_version!r}")

    previous = sm.get_secret_value(SecretId=secret_arn, VersionStage="AWSPREVIOUS")
    assert previous["SecretString"] == original, (
        f"AWSPREVIOUS is {previous['SecretString']!r}, expected the original {original!r}")
    assert previous["VersionId"] == created["VersionId"], (
        f"AWSPREVIOUS is version {previous['VersionId']!r}, not the original version")

    stages = {v["VersionId"]: sorted(v["VersionStages"])
              for v in sm.list_secret_version_ids(SecretId=secret_arn)["Versions"]}
    assert stages == {created["VersionId"]: ["AWSPREVIOUS"], new_version: ["AWSCURRENT"]}, (
        f"version stages after the workflow were {stages!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
