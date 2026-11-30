"""durable-kms-key-set-on-update-is-probed-by-dry-run-generate-data-key-and-decrypt."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-kms-key-set-on-update-is-probed-by-dry-run-generate-data-key-and-decrypt"
GROUP = "durable-encryption"
SERVICES = ["cloudtrail", "kms", "lambda"]

_LABEL = {"Key": "sim2real", "Value": "durable-dry-run-probe"}

_HANDLER = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def shout(step_context, phrase):
    return {"loud": phrase.upper(), "letters": len(phrase)}


@durable_execution
def handler(event, context: DurableContext):
    return context.step(shout(event["phrase"]))
"""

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


def _durable_function(ctx, lam, iam, kms, logs, key_retirements: list):
    """A role, a symmetric key and a durable function without a key: (name, fn arn, key id, key arn, done)."""
    role = ctx.unique_name("sim2real-xsvc-durct-")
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
    name = ctx.unique_name("sim2real-xsvc-durfn-")
    done: dict = {}
    key_retirements.append(lambda k=key["KeyId"]: _retire_key(ctx, lam, kms, name, k, done))
    _on_cleanup(ctx, lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    created = _propagating(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
        DurableConfig=dict(_SETTINGS), Tags={_LABEL["Key"]: _LABEL["Value"]}),
        lambda e: e["Code"] == "InvalidParameterValueException" and "cannot be assumed" in e.get("Message", ""))
    _on_cleanup(ctx, _teardown(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, created["FunctionArn"], key["KeyId"], key["Arn"], done


def _trail(ctx, cloudtrail, attribute: dict, since, wanted, cap_s: float = 900.0) -> list:
    """Poll LookupEvents on ``attribute`` until ``wanted(records)`` holds; returns the records."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    pause = 2.0
    while True:
        records = []
        for page in cloudtrail.get_paginator("lookup_events").paginate(
                LookupAttributes=[attribute], StartTime=since, PaginationConfig={"MaxItems": 200}):
            records.extend(json.loads(e["CloudTrailEvent"]) for e in page["Events"])
        if wanted(records):
            return records
        if time.monotonic() > deadline:
            raise AssertionError(
                f"CloudTrail held {len(records)} matching record(s) when its delivery wait ran out: "
                f"{sorted({r.get('eventName', '') for r in records})!r}")
        # LookupEvents allows two requests per second per account and management events land
        # minutes after the call, so the poll backs off rather than spending that limit.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _by_lambda(records, event_name: str) -> list:
    return [r for r in records if r.get("eventName") == event_name
            and r.get("eventSource") == "kms.amazonaws.com"
            and r.get("userIdentity", {}).get("invokedBy") == "lambda.amazonaws.com"]


@tags("axis:happy-path", "cap:c3", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Setting a durable function's KMSKeyArn makes Lambda validate the key with a dry-run
    GenerateDataKey (AES_256) and a dry-run Decrypt (IGNORE_CIPHERTEXT) on that key, each under an
    encryption context naming the function's ARN, as CloudTrail records them.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    cloudtrail = ctx.client("cloudtrail")

    name, fn_arn, key_id, key_arn, done = _durable_function(ctx, lam, iam, kms, logs, key_retirements=key_retirements)
    since = datetime.now(timezone.utc) - timedelta(minutes=2)
    accepted = lam.update_function_configuration(FunctionName=name, DurableConfig={**_SETTINGS, "KMSKeyArn": key_arn})
    assert accepted["DurableConfig"].get("KMSKeyArn") == key_arn, "the update did not answer the key it set"

    records = _trail(ctx, cloudtrail, {"AttributeKey": "ResourceName", "AttributeValue": key_arn}, since,
                     lambda rs: _by_lambda(rs, "GenerateDataKey") and _by_lambda(rs, "Decrypt"))
    context = {"aws:lambda:FunctionArn": fn_arn}
    generate = _by_lambda(records, "GenerateDataKey")
    for r in generate:
        params = r.get("requestParameters") or {}
        assert params.get("dryRun") is True, f"Lambda's GenerateDataKey on the key was not a dry run: {params.get('dryRun')!r}"
        assert params.get("keyId") == key_arn, "Lambda's dry-run GenerateDataKey did not target the key ARN"
        assert params.get("keySpec") == "AES_256", f"dry-run GenerateDataKey keySpec was {params.get('keySpec')!r}"
        assert params.get("encryptionContext") == context, (
            f"dry-run GenerateDataKey context keys were {sorted(params.get('encryptionContext') or {})!r}, "
            "expected only aws:lambda:FunctionArn naming the function")
        assert r.get("errorCode") == "DryRunOperationException", (
            f"dry-run GenerateDataKey recorded errorCode {r.get('errorCode')!r}")
    decrypt = _by_lambda(records, "Decrypt")
    for r in decrypt:
        params = r.get("requestParameters") or {}
        assert params.get("dryRun") is True, f"Lambda's Decrypt on the key was not a dry run: {params.get('dryRun')!r}"
        assert params.get("dryRunModifiers") == ["IGNORE_CIPHERTEXT"], (
            f"dry-run Decrypt modifiers were {params.get('dryRunModifiers')!r}")
        assert params.get("encryptionContext") == context, (
            f"dry-run Decrypt context keys were {sorted(params.get('encryptionContext') or {})!r}")
        assert r.get("errorCode") == "DryRunOperationException", f"dry-run Decrypt recorded errorCode {r.get('errorCode')!r}"
    stored = lam.get_function_configuration(FunctionName=name)["DurableConfig"].get("KMSKeyArn")
    assert stored == key_arn, "GetFunctionConfiguration does not read the key the validated update set"

    # The durable function's delete finishes in the background; retiring the key here waits for it
    # inside the check's own budget rather than the shorter cleanup budget.
    _retire_key(ctx, lam, kms, name, key_id, done)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
