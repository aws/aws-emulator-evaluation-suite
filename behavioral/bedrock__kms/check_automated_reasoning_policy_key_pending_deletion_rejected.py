"""automated-reasoning-policy-key-pending-deletion-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-key-pending-deletion-rejected"
GROUP = "encryption"
SERVICES = ["bedrock", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {got!r}")


def _retire_key(kms, key_id: str) -> None:
    """Schedule deletion, accepting a key already pending only once a read confirms it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _drop_policy(bedrock, arn: str) -> None:
    """Delete the policy and poll until it reads not-found, so its key outlives it."""
    bedrock.delete_automated_reasoning_policy(policyArn=arn)
    deadline = time.monotonic() + 40
    while True:
        try:
            bedrock.get_automated_reasoning_policy(policyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted policy still reads back after 40 s")
        time.sleep(2)


def _create_owned(ctx, bedrock, request: dict) -> str:
    """Create a policy, register its delete at once and require an ARN of the policy shape."""
    arn = bedrock.create_automated_reasoning_policy(**request)["policyArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _drop_policy(bedrock, a), "ResourceNotFoundException"))
    shape = rf"arn:[^:]+:bedrock:{re.escape(ctx.region)}:{ctx.account}:automated-reasoning-policy/[a-z0-9]+"
    assert re.fullmatch(shape, arn), f"policyArn has an unexpected shape: {arn!r}"
    return arn


def _names(bedrock) -> set[str]:
    out = set()
    for page in bedrock.get_paginator("list_automated_reasoning_policies").paginate():
        out.update(p["name"] for p in page["automatedReasoningPolicySummaries"])
    return out


def _request(name: str, key_arn: str) -> dict:
    return {
        "name": name,
        "kmsKeyId": key_arn,
        "policyDefinition": {
            "version": "1",
            "types": [],
            "variables": [
                {"name": "parcelKg", "type": "INT", "description": "Parcel weight in whole kilograms."},
                {"name": "needsFreight", "type": "BOOL", "description": "Whether freight is needed."},
            ],
            "rules": [{"id": "F30000000001", "expression": "(=> (> parcelKg 30) needsFreight)"}],
        },
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutomatedReasoningPolicy naming a customer key pending deletion is refused with
    ValidationException and creates nothing; once the deletion is cancelled and the key enabled,
    the identical request is accepted under that key.
    """
    kms = ctx.client("kms")
    bedrock = ctx.client("bedrock")

    live = kms.create_key(
        Description="sim2real reasoning policy live key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=live["KeyId"]: _retire_key(kms, k))
    doomed = kms.create_key(
        Description="sim2real reasoning policy retiring key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=doomed["KeyId"]: _retire_key(kms, k))

    control_name = ctx.unique_name("sim2real-xsvc-arlive-")
    control = _create_owned(ctx, bedrock, _request(control_name, live["Arn"]))
    got = bedrock.get_automated_reasoning_policy(policyArn=control)
    assert got.get("kmsKeyArn") == live["Arn"], (
        f"the control policy reports kmsKeyArn {got.get('kmsKeyArn')!r}, expected the live key"
    )

    kms.schedule_key_deletion(KeyId=doomed["KeyId"], PendingWindowInDays=7)
    state = kms.describe_key(KeyId=doomed["KeyId"])["KeyMetadata"]["KeyState"]
    assert state == "PendingDeletion", f"the retiring key is {state!r}, expected PendingDeletion"

    name = ctx.unique_name("sim2real-xsvc-arpend-")
    got = _refused(lambda: _create_owned(ctx, bedrock, _request(name, doomed["Arn"])))
    assert got == (
        "ValidationException",
        "The state of the KMS key you provided isn't compatible with the operation. "
        "Check the state and try again.",
    ), f"the request naming the retiring key was refused with {got!r}"
    assert name not in _names(bedrock), "a policy with the refused request's name was listed"

    kms.cancel_key_deletion(KeyId=doomed["KeyId"])
    kms.enable_key(KeyId=doomed["KeyId"])
    # The key's new state reaches Bedrock after a short propagation, so the restore backs off.
    delay, restored = 2.0, None
    for attempt in range(8):
        try:
            restored = _create_owned(ctx, bedrock, _request(name, doomed["Arn"]))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    read = bedrock.get_automated_reasoning_policy(policyArn=restored)
    assert read.get("kmsKeyArn") == doomed["Arn"], (
        f"the policy created once the key was enabled reports kmsKeyArn {read.get('kmsKeyArn')!r}"
    )
    assert read["name"] == name, f"the restored policy is named {read['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
