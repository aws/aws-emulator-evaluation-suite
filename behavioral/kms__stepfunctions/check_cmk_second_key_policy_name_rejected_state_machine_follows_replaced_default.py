"""cmk-second-key-policy-name-rejected-state-machine-follows-replaced-default."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cmk-second-key-policy-name-rejected-state-machine-follows-replaced-default"
GROUP = "encryption"
SERVICES = ["kms", "stepfunctions"]

_TAG = "cmk-second-key-policy-name-rejected-state-machine-follows-replaced-default"
_EXTRA_NAME = "workflow"
_BAD_NAME_MSG = "Invalid policy name"
# A state machine's delete finishes in the background, still using its key.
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_assumable(ctx, fn):
    """Call ``fn`` while Step Functions still cannot assume the role created moments ago."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = err["Code"] in _PROPAGATION_CODES and "assume" in err.get("Message", "")
            if not pending or attempt == 9 or (ctx.time_left() or 300.0) < 90:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _remove_state_machine(sfn, arn: str, ctx) -> None:
    """Delete the state machine; return once a describe reports it absent."""
    sfn.delete_state_machine(stateMachineArn=arn)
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
            raise AssertionError("the state machine still existed when its delete wait ran out")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _run_once(sfn, sm_arn: str, ctx, label: str) -> None:
    """Start one execution and require it to return its input unchanged."""
    payload = {"step": label}
    exec_arn = _until_assumable(ctx, lambda: sfn.start_execution(
        stateMachineArn=sm_arn, input=json.dumps(payload)))["executionArn"]
    deadline = time.monotonic() + max(10.0, min(120.0, (ctx.time_left() or 120.0) - 60))
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the {label} execution stayed RUNNING past its wait")
        time.sleep(1.0)
    assert desc["status"] == "SUCCEEDED", (
        f"the {label} execution ended {desc['status']!r}, expected 'SUCCEEDED'"
    )
    assert json.loads(desc["output"]) == payload, (
        f"the {label} execution returned {desc.get('output')!r}, expected {payload!r}"
    )


def _policy(ctx, extra_sid: str | None) -> str:
    """A key policy keeping account-root administration, optionally with one marked statement."""
    root = f"arn:aws:iam::{ctx.account}:root"
    statements = [{"Sid": "AccountRoot", "Effect": "Allow", "Principal": {"AWS": root},
                   "Action": "kms:*", "Resource": "*"}]
    if extra_sid:
        statements.append({"Sid": extra_sid, "Effect": "Allow", "Principal": {"AWS": root},
                           "Action": "kms:DescribeKey", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A key a state machine encrypts with keeps exactly one policy: a second policy name is
    refused and leaves it alone, while writing `default` replaces it and executions keep working.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/encryption-at-rest.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-onepol-"),
        Policy=_policy(ctx, None),
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]["Arn"]
    machines: list[str] = []
    _on_cleanup(ctx, lambda: _retire_key(kms, sfn, key_arn, machines))

    role = ctx.unique_name("sim2real-xsvc-onepol-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": _TAG}],
    )["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="use-workflow-key",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                           "Resource": key_arn}],
        }),
    )
    _on_cleanup(ctx, _teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="use-workflow-key"),
        "NoSuchEntity"))

    definition = json.dumps({"StartAt": "Echo",
                             "States": {"Echo": {"Type": "Pass", "End": True}}})
    sm_arn = _until_assumable(ctx, lambda: sfn.create_state_machine(
        name=ctx.unique_name("sim2real-xsvc-onepol-"),
        definition=definition,
        roleArn=role_arn,
        encryptionConfiguration={"type": "CUSTOMER_MANAGED_KMS_KEY", "kmsKeyId": key_arn},
        tags=[{"key": "sim2real", "value": _TAG}],
    ))["stateMachineArn"]
    _on_cleanup(ctx, lambda: _remove_state_machine(sfn, sm_arn, ctx))
    machines.append(sm_arn)

    _run_once(sfn, sm_arn, ctx, "control")
    names = kms.list_key_policies(KeyId=key_arn)["PolicyNames"]
    assert names == ["default"], f"a new key listed policy names {names!r}, expected ['default']"
    before = json.loads(kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])

    # A second, separately named policy on the same key.
    got = _refusal(lambda: kms.put_key_policy(
        KeyId=key_arn, PolicyName=_EXTRA_NAME, Policy=_policy(ctx, "SecondPolicy")))
    assert got == ("ValidationException", _BAD_NAME_MSG), (
        f"PutKeyPolicy under a second name answered {got!r}, expected "
        f"('ValidationException', {_BAD_NAME_MSG!r})"
    )
    names = kms.list_key_policies(KeyId=key_arn)["PolicyNames"]
    assert names == ["default"], f"after the refusal the key lists {names!r}, expected ['default']"
    after = json.loads(kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])
    assert after == before, f"the refused write changed the default policy to {after!r}"
    _run_once(sfn, sm_arn, ctx, "after-refusal")

    # Its legal neighbour: the same document written as `default` replaces the one policy.
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=_policy(ctx, "SecondPolicy"))
    names = kms.list_key_policies(KeyId=key_arn)["PolicyNames"]
    assert names == ["default"], f"after the replacement the key lists {names!r}, expected one"
    sids = [s.get("Sid") for s in json.loads(
        kms.get_key_policy(KeyId=key_arn, PolicyName="default")["Policy"])["Statement"]]
    assert sids == ["AccountRoot", "SecondPolicy"], (
        f"the replaced default policy carries statements {sids!r}, expected both written"
    )
    described = sfn.describe_state_machine(stateMachineArn=sm_arn)
    assert json.loads(described["definition"]) == json.loads(definition), (
        f"the definition decrypted under the replaced policy reads {described['definition']!r}"
    )
    assert described["encryptionConfiguration"]["kmsKeyId"] == key_arn, (
        "the state machine no longer reports the check's key after the policy replacement"
    )
    _run_once(sfn, sm_arn, ctx, "after-replacement")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
