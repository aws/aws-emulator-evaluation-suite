"""create-policy-engine-with-disabled-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-engine-with-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_BUSY = ("CREATING", "UPDATING", "DELETING")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, what, budget_s=300.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _error(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _engine_status(control, engine_id):
    try:
        return control.get_policy_engine(policyEngineId=engine_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_engine(control, engine_id):
    """Delete once the engine is out of a busy state, then wait until it reads as not found."""
    status = _wait_for(lambda: _engine_status(control, engine_id),
                       lambda s: s not in _BUSY, what="policy engine settled")
    if status is None:
        return
    try:
        control.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _engine_status(control, engine_id), lambda s: s is None,
              what="policy engine deleted")


def _engine_names(control):
    pages = control.get_paginator("list_policy_engines").paginate()
    return {item["name"] for page in pages for item in page["policyEngines"]}


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _new_key(ctx, kms):
    """A key of the check's own; its deletion is scheduled last, after every engine is gone."""
    arn = kms.create_key(Description="sim2real policy engine encryption key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7),
        "NotFoundException"))
    return arn


def _create_engine(ctx, control, name, key_arn):
    created = control.create_policy_engine(name=name, encryptionKeyArn=key_arn,
                                           tags={"sim2real": CHECK})
    engine_id = created["policyEngineId"]
    ctx.on_cleanup(lambda: _remove_engine(control, engine_id))
    return created


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyEngine with a disabled customer managed key is refused and creates nothing,
    while the same request naming an enabled key succeeds and reads back that key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")
    disabled_arn = _new_key(ctx, kms)
    enabled_arn = _new_key(ctx, kms)
    kms.disable_key(KeyId=disabled_arn)
    name = ctx.unique_name("sim2real_xsvc_pekey_").replace("-", "_")

    code, message = _error(lambda: _create_engine(ctx, control, name, disabled_arn))
    assert (code, message) == ("ValidationException",
                               "KMS key is in Disabled state, must be Enabled"), (
        f"a disabled key gave {code!r}: {message!r}"
    )
    assert name not in _engine_names(control), "a refused CreatePolicyEngine still listed the engine"

    created = _create_engine(ctx, control, name, enabled_arn)
    status = _wait_for(lambda: _engine_status(control, created["policyEngineId"]),
                       lambda s: s not in _BUSY, what="policy engine out of CREATING")
    assert status == "ACTIVE", f"policy engine with an enabled key ended {status!r}, not ACTIVE"
    read = control.get_policy_engine(policyEngineId=created["policyEngineId"])
    assert read["encryptionKeyArn"] == enabled_arn, (
        f"GetPolicyEngine encryptionKeyArn is {read.get('encryptionKeyArn')!r}, not the enabled key"
    )
    assert name in _engine_names(control), "the accepted engine is missing from ListPolicyEngines"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
