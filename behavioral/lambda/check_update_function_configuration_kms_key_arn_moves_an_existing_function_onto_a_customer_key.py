"""update-function-configuration-kms-key-arn-moves-an-existing-function-onto-a-customer-key."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-kms-key-arn-moves-an-existing-function-onto-a-customer-key"
GROUP = "function-encryption"
SERVICES = ["lambda"]

_BUILD = "kms-move-build-7"
_SOURCE = f'''
import os


def handler(event, context):
    return {{"greeting": os.environ["GREETING"], "build": "{_BUILD}"}}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 10.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _until(probe, what: str, budget_s: float = 180.0, every_s: float = 2.0):
    """First truthy ``probe()`` result; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(every_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_key(ctx, kms) -> str:
    """A symmetric key this account administers, usable by Lambda for its own functions here."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdministers", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "LambdaUsesForThisAccountsFunctions", "Effect": "Allow",
         "Principal": {"Service": "lambda.amazonaws.com"},
         "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
         "Condition": {"StringLike": {"kms:EncryptionContext:aws:lambda:FunctionArn":
                                      f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:*"}}},
    ]}
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-fnkey-"), Policy=json.dumps(policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    return key["Arn"]


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-fnkey-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _delete_function(lam, fn: str) -> None:
    """DeleteFunction, then wait until reads find it gone before its key and role are removed."""
    lam.delete_function(FunctionName=fn)
    deadline = time.monotonic() + 40
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("function still readable 40s after its delete")
        time.sleep(2)


def _settled(lam, fn: str) -> dict:
    """The configuration once the last update has finished; a failed update raises."""
    def done():
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("LastUpdateStatus") == "Failed":
            raise AssertionError(f"update failed: {cfg.get('LastUpdateStatusReasonCode')!r}")
        ok = cfg["State"] == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful")
        return cfg if ok else None
    return _until(done, "the function configuration to settle", 120)


def _call(lam, fn: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the function raised: {body!r}"
    return body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration with KMSKeyArn moves an existing function onto a customer key,
    leaving its uploaded package's key alone; the function keeps running, and an empty value clears it.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/encrypt-zip-package.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-fnkey-fn-")
    greeting = ctx.unique_name("hello-")
    expected = {"greeting": greeting, "build": _BUILD}

    key_arn = _make_key(ctx, kms)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role_arn = _make_role(ctx, iam)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10,
                Environment={"Variables": {"GREETING": greeting}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    "cannot be assumed" not in msg or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))

    before = _settled(lam, fn)
    assert "KMSKeyArn" not in before, f"a function made without a key reports {before.get('KMSKeyArn')!r}"
    assert _call(lam, fn) == expected, "the function did not answer before the key change"

    lam.update_function_configuration(FunctionName=fn, KMSKeyArn=key_arn)
    moved = _settled(lam, fn)
    assert moved.get("KMSKeyArn") == key_arn, (
        f"after the update the configuration names key {moved.get('KMSKeyArn')!r}")
    assert moved["RevisionId"] != before["RevisionId"], "the key change did not produce a new revision"
    code = lam.get_function(FunctionName=fn)["Code"]
    assert "SourceKMSKeyArn" not in code, (
        f"a configuration update changed the uploaded package's key to {code.get('SourceKMSKeyArn')!r}")
    got = _call(lam, fn)
    assert got == expected, f"under the customer key the function answered {got!r}"

    lam.update_function_configuration(FunctionName=fn, KMSKeyArn="")
    cleared = _settled(lam, fn)
    assert "KMSKeyArn" not in cleared, f"an empty KMSKeyArn left {cleared.get('KMSKeyArn')!r}"
    got = _call(lam, fn)
    assert got == expected, f"after the key was cleared the function answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
