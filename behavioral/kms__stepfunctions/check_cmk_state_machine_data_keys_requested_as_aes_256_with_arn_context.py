"""cmk-state-machine-data-keys-requested-as-aes-256-with-arn-context."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-state-machine-data-keys-requested-as-aes-256-with-arn-context"
GROUP = "encryption"
SERVICES = ["kms", "stepfunctions"]

_TAG = "cmk-state-machine-data-keys-requested-as-aes-256-with-arn-context"
_CONTEXT_KEY = "aws:states:stateMachineArn"
_STATES_PRINCIPAL = "states.amazonaws.com"
# CloudTrail delivery of a management event, and the background delete of a state machine.
_TRAIL_WAIT_S = 1200.0
_DELETE_WAIT_S = 780.0
_DELETE_FLOOR_S = 600.0
_PROPAGATION_CODES = frozenset({"AccessDeniedException", "KmsAccessDeniedException"})


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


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


def _retry_role(ctx, fn):
    """Call ``fn`` until the freshly created execution role is assumable by Step Functions."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] in _PROPAGATION_CODES and "assume" in err.get("Message", "")
            if not waiting or attempt == 9 or (ctx.time_left() or 300.0) < 120:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _delete_state_machine(sfn, arn: str, ctx) -> None:
    """Delete the state machine and wait until a describe no longer finds it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    # The service finishes the delete in the background, still using the key.
    deadline = time.monotonic() + max(_DELETE_FLOOR_S, min(_DELETE_WAIT_S, (ctx.time_left() or _DELETE_WAIT_S)))
    pause = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine was still described after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _wait_execution(sfn, arn: str, ctx) -> dict:
    """Poll DescribeExecution until the execution leaves RUNNING."""
    deadline = time.monotonic() + max(10.0, min(180.0, (ctx.time_left() or 180.0) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the execution was still RUNNING when its wait ran out")
        time.sleep(1.0)


def _states_data_key_events(trail, key_arn: str, since) -> list[dict]:
    """Every GenerateDataKey record on this key that Step Functions sent."""
    found = []
    pages = trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
        StartTime=since,
    )
    for page in pages:
        for ev in page["Events"]:
            if ev.get("EventName") != "GenerateDataKey":
                continue
            body = json.loads(ev["CloudTrailEvent"])
            if body.get("userIdentity", {}).get("invokedBy") == _STATES_PRINCIPAL:
                found.append(body)
    return found


def _retire_key(kms, sfn, key_arn: str, machines: list[str]) -> None:
    """Schedule the key's deletion only once no state machine made with it still exists."""
    for arn in machines:
        try:
            sfn.describe_state_machine(stateMachineArn=arn, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                continue
            raise
        raise AssertionError("the key was kept: a state machine using it still exists")
    try:
        _schedule_key_deletion(kms, KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A state machine under a customer managed key gets its data keys from KMS GenerateDataKey as
    AES_256, bound to an encryption context naming that state machine's ARN.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/encryption-at-rest.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    trail = ctx.client("cloudtrail")
    since = datetime.now(timezone.utc) - timedelta(minutes=2)

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-sfnkey-"),
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]["Arn"]
    machines: list[str] = []
    _on_cleanup(ctx, lambda: _retire_key(kms, sfn, key_arn, machines))

    role = ctx.unique_name("sim2real-xsvc-sfnkey-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": _STATES_PRINCIPAL},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="execution-key-use",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                        "Resource": key_arn,
                    }
                ],
            }
        ),
    )
    _on_cleanup(ctx, 
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="execution-key-use"),
            "NoSuchEntity",
        )
    )

    marker = ctx.unique_name("payload-")
    definition = {
        "StartAt": "Emit",
        "States": {"Emit": {"Type": "Pass", "Result": {"marker": marker}, "End": True}},
    }
    sm_arn = _retry_role(
        ctx,
        lambda: sfn.create_state_machine(
            name=ctx.unique_name("sim2real-xsvc-sfnkey-"),
            definition=json.dumps(definition),
            roleArn=role_arn,
            type="STANDARD",
            encryptionConfiguration={
                "type": "CUSTOMER_MANAGED_KMS_KEY",
                "kmsKeyId": key_arn,
                "kmsDataKeyReusePeriodSeconds": 60,
            },
            tags=[{"key": "sim2real", "value": _TAG}],
        ),
    )["stateMachineArn"]
    _on_cleanup(ctx, lambda: _delete_state_machine(sfn, sm_arn, ctx))
    machines.append(sm_arn)

    exec_arn = _retry_role(
        ctx, lambda: sfn.start_execution(stateMachineArn=sm_arn, input=json.dumps({"seed": marker}))
    )["executionArn"]
    desc = _wait_execution(sfn, exec_arn, ctx)
    assert desc["status"] == "SUCCEEDED", (
        f"the encrypted execution ended {desc['status']!r}, expected 'SUCCEEDED'"
    )
    assert json.loads(desc["output"]) == {"marker": marker}, (
        f"the decrypted execution output was {desc.get('output')!r}, expected the Pass result"
    )

    # CloudTrail delivers management events minutes after the call; the wait is bounded by the
    # check's own remaining time.
    budget_s = max(30.0, min(_TRAIL_WAIT_S, (ctx.time_left() or _TRAIL_WAIT_S) - 90))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        events = _states_data_key_events(trail, key_arn, since)
        if events:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no GenerateDataKey record sent by {_STATES_PRINCIPAL} for the state machine's "
                f"key appeared in CloudTrail within {budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 30.0)

    for body in events:
        params = body.get("requestParameters") or {}
        assert body.get("eventSource") == "kms.amazonaws.com", (
            f"a data-key record came from {body.get('eventSource')!r}, expected 'kms.amazonaws.com'"
        )
        assert "errorCode" not in body, (
            f"a data-key request on the state machine's key was refused: {body.get('errorCode')!r}"
        )
        assert params.get("keySpec") == "AES_256", (
            f"Step Functions asked for keySpec {params.get('keySpec')!r}, expected 'AES_256'"
        )
        assert "numberOfBytes" not in params, (
            f"Step Functions sized the data key by numberOfBytes={params.get('numberOfBytes')!r} "
            "instead of keySpec"
        )
        assert params.get("encryptionContext") == {_CONTEXT_KEY: sm_arn}, (
            f"the data key's encryption context was {params.get('encryptionContext')!r}, expected "
            f"exactly {_CONTEXT_KEY} naming the state machine"
        )
        named = {r.get("ARN") for r in body.get("resources") or []}
        assert key_arn in named, (
            f"the data-key record names {len(named)} resource(s), none of them the check's key"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
