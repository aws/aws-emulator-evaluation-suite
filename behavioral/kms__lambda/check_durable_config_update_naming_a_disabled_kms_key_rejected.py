"""durable-config-update-naming-a-disabled-kms-key-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-config-update-naming-a-disabled-kms-key-rejected"
GROUP = "durable-encryption"
SERVICES = ["kms", "lambda"]

_LABEL = {"Key": "sim2real", "Value": "durable-disabled-key"}

_HANDLER = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def shout(step_context, phrase):
    return {"loud": phrase.upper(), "letters": len(phrase)}


@durable_execution
def handler(event, context: DurableContext):
    return context.step(shout(event["phrase"]))
"""

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")
_SETTINGS = {"ExecutionTimeout": 300, "RetentionPeriodInDays": 1}
_DISABLED = ("Lambda was unable to configure your durable function because the specified KMS key {key} "
             "is disabled. Please check your KMS key settings. KMS Exception: DescribeKey KMS Message: "
             "Key is disabled")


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


def _retire_keys(queue: list) -> None:
    """Retire the queued keys, newest first, as run()'s first-registered and so last teardown.

    The first failure stops the rest, leaving their keys enabled.
    """
    while queue:
        queue.pop()()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 1.0,
                    budget_s: float = 15.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _window(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` that leaves a minute for teardown, never below 5 s."""
    return max(5.0, min(cap_s, (ctx.time_left() or cap_s) - 60))


def _propagating(ctx, fn, matches, attempts: int = 10):
    """Call ``fn``, retrying with backoff while ``matches(error)`` says IAM is still propagating."""
    deadline = time.monotonic() + _window(ctx, 120)
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if not matches(exc.response["Error"]) or attempt == attempts - 1 or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("propagation retry fell through")


def _function_gone(ctx, lam, name: str) -> None:
    """Delete the function if it is there, then poll until GetFunction answers not-found."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(45.0, min(180.0, (ctx.time_left() or 180.0) - 20))
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the function was still readable after DeleteFunction and its wait")
        time.sleep(2)


def _retire_key(ctx, lam, kms, fn_name: str, key_id: str, done: dict) -> None:
    """Schedule the key's deletion only once the function that used it is confirmed gone."""
    if done.get("key"):
        return
    _function_gone(ctx, lam, fn_name)
    _schedule_key_deletion(kms, KeyId=key_id, PendingWindowInDays=7)
    done["key"] = True


def _run_to_end(ctx, lam, name: str, version: str, phrase: str) -> str:
    """Invoke one durable execution of ``version`` and poll it to SUCCEEDED; returns its ARN."""
    label = ctx.unique_name("exec")
    out = lam.invoke(FunctionName=name, Qualifier=version, InvocationType="RequestResponse",
                     Payload=json.dumps({"phrase": phrase}).encode(), DurableExecutionName=label)
    assert "FunctionError" not in out, f"durable handler raised: {out['Payload'].read()!r}"
    arn = out["DurableExecutionArn"]
    deadline = time.monotonic() + _window(ctx, 180)
    while True:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"durable execution still {status!r} when its wait ran out")
        time.sleep(2)
    assert status == "SUCCEEDED", f"durable execution ended {status!r}, expected 'SUCCEEDED'"
    return arn


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it answered members {sorted(got)!r}")


def _stored_key(lam, name: str):
    """The KMSKeyArn GetFunctionConfiguration reads in DurableConfig, or None."""
    return lam.get_function_configuration(FunctionName=name)["DurableConfig"].get("KMSKeyArn") or None


def _new_version(lam, name: str) -> str:
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=name)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return version


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Lambda refuses a DurableConfig update naming a disabled KMS key and keeps the function's
    default encryption; once the key is enabled the identical update succeeds and the next
    durable execution runs under that key.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-durdis-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_LABEL])["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    runtime_calls = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": "*",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-runtime", PolicyDocument=json.dumps(runtime_calls))
    _on_cleanup(ctx, _teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="durable-runtime"), "NoSuchEntity"))

    key_policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "Owner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "LambdaService", "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        {"Sid": "ExecutionRole", "Effect": "Allow", "Principal": {"AWS": role_arn},
         "Action": "kms:Decrypt", "Resource": "*"},
    ]}
    key = _propagating(ctx, lambda: kms.create_key(
        Description="sim2real durable payload key, disabled then enabled", Policy=json.dumps(key_policy),
        Tags=[{"TagKey": _LABEL["Key"], "TagValue": _LABEL["Value"]}])["KeyMetadata"],
        lambda e: e["Code"] == "MalformedPolicyDocumentException")
    key_id, key_arn = key["KeyId"], key["Arn"]
    name = ctx.unique_name("sim2real-xsvc-durfn-")
    done: dict = {}
    key_retirements.append(lambda: _retire_key(ctx, lam, kms, name, key_id, done))
    _on_cleanup(ctx, lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    _propagating(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
        DurableConfig=dict(_SETTINGS), Tags={_LABEL["Key"]: _LABEL["Value"]}),
        lambda e: e["Code"] == "InvalidParameterValueException" and "cannot be assumed" in e.get("Message", ""))
    _on_cleanup(ctx, _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Positive control: the same DurableConfig update without a key is accepted.
    lam.update_function_configuration(FunctionName=name, DurableConfig=dict(_SETTINGS))
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The key is disabled while nothing uses it yet.
    kms.disable_key(KeyId=key_id)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"DisableKey left KeyState {state!r}"
    with_key = {**_SETTINGS, "KMSKeyArn": key_arn}
    got = _refusal(lambda: lam.update_function_configuration(FunctionName=name, DurableConfig=with_key))
    assert got == ("InvalidParameterValueException", _DISABLED.format(key=key_arn)), (
        f"the update naming a disabled key answered code {got[0]!r} message {got[1].replace(key_arn, '<key>')!r}")
    assert _stored_key(lam, name) is None, "the refused update still left a KMSKeyArn in DurableConfig"

    kms.enable_key(KeyId=key_id)
    accepted = lam.update_function_configuration(FunctionName=name, DurableConfig=with_key)
    assert accepted["DurableConfig"].get("KMSKeyArn") == key_arn, (
        "the update naming the re-enabled key did not answer that key in DurableConfig")
    assert _stored_key(lam, name) == key_arn, "GetFunctionConfiguration does not read the re-enabled key"

    phrase = ctx.unique_name("after")
    execution = _run_to_end(ctx, lam, name, _new_version(lam, name), phrase)
    seen = lam.get_durable_execution(DurableExecutionArn=execution, IncludeExecutionData=True)
    assert seen["DurableConfig"].get("KMSKeyArn") == key_arn, (
        "the execution started after the accepted update does not name the re-enabled key")
    assert json.loads(seen["Result"]) == {"loud": phrase.upper(), "letters": len(phrase)}, (
        f"the execution's Result decrypted as {seen['Result']!r}")

    # The durable function's delete finishes in the background; retiring the key here waits for it
    # inside the check's own budget rather than the shorter cleanup budget.
    _retire_key(ctx, lam, kms, name, key_id, done)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
