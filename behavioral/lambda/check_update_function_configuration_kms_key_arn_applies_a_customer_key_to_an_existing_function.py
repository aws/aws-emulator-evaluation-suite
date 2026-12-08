"""update-function-configuration-kms-key-arn-applies-a-customer-key-to-an-existing-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-kms-key-arn-applies-a-customer-key-to-an-existing-function"
GROUP = "encryption"
SERVICES = ["lambda"]

_SOURCE = """\
import os


def handler(event, context):
    return {"seen": os.environ.get("PROBE_VALUE"), "asked": event.get("ask")}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionConfiguration KMSKeyArn puts a customer managed key on a function made without
    one: the key gains a Decrypt grant pinned to the function, which keeps serving its environment,
    and an empty KMSKeyArn takes the key off again.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/encrypt-zip-package.html
    """
    lam = ctx.client("lambda")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    key_arn = _own_key(ctx, kms)
    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-kmsupd-")
    value = ctx.unique_name("v-")
    _make_function(
        ctx, lam, logs, fn,
        Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _zip("index.py", _SOURCE)}, MemorySize=128, Timeout=15,
        Environment={"Variables": {"PROBE_VALUE": value}},
        Tags={"sim2real": CHECK},
    )

    before = lam.get_function_configuration(FunctionName=fn)
    assert "KMSKeyArn" not in before, (
        f"a function created without a key reports KMSKeyArn {before.get('KMSKeyArn')!r}"
    )
    assert _function_grants(kms, key_arn, before["FunctionArn"]) == [], (
        "the key carries a grant for the function before any update named the key"
    )
    first = _call(lam, fn, "one")
    assert first == (200, None, {"seen": value, "asked": "one"}), f"first invoke returned {first!r}"

    upd = lam.update_function_configuration(FunctionName=fn, KMSKeyArn=key_arn)
    assert upd.get("KMSKeyArn") == key_arn, (
        f"UpdateFunctionConfiguration answered KMSKeyArn {upd.get('KMSKeyArn')!r}, not the key it named"
    )
    _settled(lam, fn)
    after = lam.get_function_configuration(FunctionName=fn)
    assert after.get("KMSKeyArn") == key_arn, (
        f"GetFunctionConfiguration reports KMSKeyArn {after.get('KMSKeyArn')!r} after the update"
    )

    grants = _wait_for(
        lambda: _function_grants(kms, key_arn, after["FunctionArn"]),
        lambda gs: len(gs) > 0, budget_s=60, what="a KMS grant scoped to the function",
    )
    ops = [sorted(g.get("Operations", [])) for g in grants]
    assert all("Decrypt" in o for o in ops), f"the function's grants on the key allow {ops!r}"
    retiring = sorted({g.get("RetiringPrincipal") for g in grants})
    assert retiring == [f"lambda.{ctx.region}.amazonaws.com"], (
        f"the function's grants name retiring principals {retiring!r}"
    )

    second = _call(lam, fn, "two")
    assert second == (200, None, {"seen": value, "asked": "two"}), (
        f"after the key was applied the function returned {second!r}"
    )

    lam.update_function_configuration(FunctionName=fn, KMSKeyArn="")
    _settled(lam, fn)
    cleared = lam.get_function_configuration(FunctionName=fn)
    assert "KMSKeyArn" not in cleared, (
        f"an empty KMSKeyArn left the function reporting {cleared.get('KMSKeyArn')!r}"
    )
    third = _call(lam, fn, "three")
    assert third == (200, None, {"seen": value, "asked": "three"}), (
        f"after the key was cleared the function returned {third!r}"
    )


def _call(lam, fn: str, ask: str):
    """Invoke synchronously; (status, function error, decoded payload)."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"ask": ask}).encode())
    return resp["StatusCode"], resp.get("FunctionError"), json.loads(resp["Payload"].read())


def _function_grants(kms, key_arn: str, function_arn: str) -> list:
    """The key's grants whose encryption context pins them to ``function_arn``."""
    out, kw = [], {"KeyId": key_arn}
    while True:
        page = kms.list_grants(**kw)
        for g in page.get("Grants", []):
            pinned = (g.get("Constraints") or {}).get("EncryptionContextEquals", {})
            if pinned.get("aws:lambda:FunctionArn") == function_arn:
                out.append(g)
        if not page.get("Truncated"):
            return out
        kw["Marker"] = page["NextMarker"]


def _zip(name: str, text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(probe, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _own_key(ctx, kms) -> str:
    """A symmetric key of this check's own, scheduled for deletion as the last cleanup step."""
    key = kms.create_key(
        Description=f"sim2real {CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=key["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return key["Arn"]


def _own_role(ctx) -> str:
    """An execution role that grants nothing: the handler reads only its own environment."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kmsupd-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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


def _drop_function(lam, name: str) -> None:
    """Delete the function and read until it is gone, so the key outlives it."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still readable 120s after its delete")
        time.sleep(2)


def _make_function(ctx, lam, logs, name: str, **kwargs) -> None:
    """CreateFunction, retrying only while the new role cannot yet be assumed; waits for Active."""
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, **kwargs)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda: _drop_function(lam, name))
    _settled(lam, name)


def _settled(lam, name: str) -> dict:
    """Read until the function is Active with no update in flight."""
    return _wait_for(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
        budget_s=180, what=f"{name} Active and settled",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
