"""create-function-kms-key-arn-naming-a-replica-in-another-region-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-kms-key-arn-naming-a-replica-in-another-region-rejected"
GROUP = "kms-lambda"
SERVICES = ["kms", "lambda"]

# The replica sits in a second Region of the same account, the first of these that is not the
# run's; every function stays in the run's Region.
_SECOND_REGIONS = ("us-east-1", "us-east-2")

_CODE = """
import os


def handler(event, context):
    return {"value": os.environ.get("GUARDED")}
"""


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


def _replica_region(ctx) -> str:
    return next(r for r in _SECOND_REGIONS if r != ctx.region)


def _window(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 90.0))


def _error(fn) -> tuple:
    """(code, message) of the refusal; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _retire_key(kms, key_id: str):
    def undo() -> None:
        try:
            _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _CODE)
    return buf.getvalue()


def _gone(lam, name: str) -> None:
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 40
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("function still listed 40s after its delete")
        time.sleep(2)


def _reap_log_group(logs, name: str, budget_s: float = 30.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _remove_role(iam, role: str, policy_name: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy_name),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a KMSKeyArn naming the multi-Region replica in another Region,
    creating nothing, while the identical call naming the primary in its own Region succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    replica_region = _replica_region(ctx)
    kms_other = ctx.client("kms", region=replica_region)
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    tag = [{"TagKey": "sim2real", "TagValue": CHECK}]

    primary_arn = kms.create_key(
        Description="sim2real-xsvc multi-Region primary for a Region-bound function",
        MultiRegion=True, Tags=tag,
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, _retire_key(kms, primary_arn))
    replica_arn = kms.replicate_key(
        KeyId=primary_arn, ReplicaRegion=replica_region,
        Description="sim2real-xsvc replica a function cannot name", Tags=tag,
    )["ReplicaKeyMetadata"]["Arn"]
    _on_cleanup(ctx, _retire_key(kms_other, replica_arn))

    deadline = time.monotonic() + _window(ctx, 180.0)
    while True:
        state = kms_other.describe_key(KeyId=replica_arn)["KeyMetadata"]["KeyState"]
        if state == "Enabled":
            break
        assert time.monotonic() < deadline, f"the replica stayed {state!r}, never Enabled"
        time.sleep(2)

    role = ctx.unique_name("sim2real-xsvc-mrk-reg-")
    policy_name = "decrypt-guarded-environment"
    _on_cleanup(ctx, lambda: _remove_role(iam, role, policy_name))
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=role, PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "kms:Decrypt",
                           "Resource": [primary_arn, replica_arn]}],
        }),
    )

    def create(name: str, key_arn: str):
        return lam.create_function(
            FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
            Code={"ZipFile": _archive()}, Timeout=10, KMSKeyArn=key_arn,
            Environment={"Variables": {"GUARDED": "kept"}}, Tags={"sim2real": CHECK},
        )

    control = ctx.unique_name("sim2real-xsvc-mrk-own-")
    _on_cleanup(ctx, lambda: _reap_log_group(logs, f"/aws/lambda/{control}"))
    _on_cleanup(ctx, lambda: _gone(lam, control))
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            create(control, primary_arn)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role is not assumable by Lambda until IAM propagates it.
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    lam.get_waiter("function_active_v2").wait(
        FunctionName=control, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    assert lam.get_function_configuration(FunctionName=control)["KMSKeyArn"] == primary_arn, (
        "the control function does not report the primary key it was created with"
    )

    refused = ctx.unique_name("sim2real-xsvc-mrk-far-")
    _on_cleanup(ctx, lambda: _gone(lam, refused))
    got = _error(lambda: create(refused, replica_arn))
    assert got == (
        "InvalidParameterValueException",
        "Lambda was unable to encrypt your environment variables because the KMS key was not "
        "found. Please check your KMS key settings. KMS Exception: NotFoundException "
        f"KMS Message: Invalid arn {replica_region}",
    ), f"a KMSKeyArn in another Region gave {got!r}"

    code, _ = _error(lambda: lam.get_function(FunctionName=refused))
    assert code == "ResourceNotFoundException", (
        f"after the refused CreateFunction, GetFunction answered {code!r}: a function exists"
    )

    deadline = time.monotonic() + _window(ctx, 90.0)
    delay = 2.0
    for _ in range(10):
        try:
            resp = lam.invoke(FunctionName=control, Payload=b"{}")
            break
        except ClientError as exc:
            # The role's kms:Decrypt grant may still be propagating on the first cold start.
            if exc.response["Error"]["Code"] != "KMSAccessDeniedException":
                raise
            if time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    else:
        raise AssertionError("the control function never decrypted its environment")
    body = json.loads(resp["Payload"].read().decode())
    assert "FunctionError" not in resp and body == {"value": "kept"}, (
        f"the control function under the primary key answered {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
