"""durable-config-update-omitting-kms-key-arn-keeps-the-key-and-an-empty-one-clears-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-config-update-omitting-kms-key-arn-keeps-the-key-and-an-empty-one-clears-it"
GROUP = "durable-encryption"
SERVICES = ["kms", "lambda"]

_LABEL = {"Key": "sim2real", "Value": "durable-key-removal"}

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


def _shape(config: dict) -> dict:
    """DurableConfig with the key ARN reduced to its presence, for failure messages."""
    return {k: ("<arn>" if k == "KMSKeyArn" and v else v) for k, v in config.items()}


def _assert_stored(lam, name: str, key_arn) -> None:
    """GetFunctionConfiguration's DurableConfig is the settings plus ``key_arn`` (None: no key)."""
    stored = lam.get_function_configuration(FunctionName=name)["DurableConfig"]
    assert (stored.get("KMSKeyArn") or None) == key_arn, (
        f"GetFunctionConfiguration reads DurableConfig members {_shape(stored)!r}; "
        f"expected {'the configured key' if key_arn else 'no key'}")
    rest = {k: v for k, v in stored.items() if k != "KMSKeyArn"}
    assert rest == _SETTINGS, f"DurableConfig settings read {rest!r}, expected {_SETTINGS!r}"


def _publish(lam, name: str) -> str:
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=name)["Version"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, Qualifier=version, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return version


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DurableConfig update that omits KMSKeyArn keeps the function's key for later executions; one
    with an empty KMSKeyArn clears it, so the next execution carries no key and still serves its
    data, while executions started under the key keep naming it and still decrypt.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-xsvc-durkey-")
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
        Description="sim2real durable payload key", Policy=json.dumps(key_policy),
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
    created = _propagating(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
        DurableConfig={**_SETTINGS, "KMSKeyArn": key_arn}, Tags={_LABEL["Key"]: _LABEL["Value"]}),
        lambda e: e["Code"] == "InvalidParameterValueException" and "cannot be assumed" in e.get("Message", ""))
    _on_cleanup(ctx, _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException"))
    assert created["DurableConfig"].get("KMSKeyArn") == key_arn, (
        f"CreateFunction echoed DurableConfig members {_shape(created['DurableConfig'])!r} without its key")

    first_phrase = ctx.unique_name("first")
    first = _run_to_end(ctx, lam, name, _publish(lam, name), first_phrase)

    kept = lam.update_function_configuration(FunctionName=name, DurableConfig=dict(_SETTINGS))
    assert kept["DurableConfig"].get("KMSKeyArn") == key_arn, (
        f"an update omitting KMSKeyArn answered DurableConfig members {_shape(kept['DurableConfig'])!r}; "
        "expected the configured key to be kept")
    _assert_stored(lam, name, key_arn)
    second_phrase = ctx.unique_name("second")
    second = _run_to_end(ctx, lam, name, _publish(lam, name), second_phrase)

    cleared = lam.update_function_configuration(FunctionName=name, DurableConfig={**_SETTINGS, "KMSKeyArn": ""})
    assert "KMSKeyArn" not in cleared["DurableConfig"], (
        f"an update with an empty KMSKeyArn answered DurableConfig members {_shape(cleared['DurableConfig'])!r}")
    _assert_stored(lam, name, None)
    third_phrase = ctx.unique_name("third")
    third = _run_to_end(ctx, lam, name, _publish(lam, name), third_phrase)

    for arn, phrase, want, label in ((first, first_phrase, key_arn, "first"),
                                     (second, second_phrase, key_arn, "second"),
                                     (third, third_phrase, None, "third")):
        got = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
        assert (got["DurableConfig"].get("KMSKeyArn") or None) == want, (
            f"the {label} execution reports DurableConfig members {_shape(got['DurableConfig'])!r}")
        assert json.loads(got["InputPayload"]) == {"phrase": phrase}, (
            f"the {label} execution's InputPayload read back as {got['InputPayload']!r}")
        assert json.loads(got["Result"]) == {"loud": phrase.upper(), "letters": len(phrase)}, (
            f"the {label} execution's Result read back as {got['Result']!r}")
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"the former key reads KeyState {state!r}; clearing it from the function must not change it"

    # The durable function's delete finishes in the background; retiring the key here waits for it
    # inside the check's own budget rather than the shorter cleanup budget.
    _retire_key(ctx, lam, kms, name, key_id, done)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
