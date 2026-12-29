"""invoke-alias-qualifier-in-another-letter-case-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-alias-qualifier-in-another-letter-case-rejected"
GROUP = "alias-routing"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'mark': os.environ['MARK'], 'version': context.function_version}\n"
)


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _guarded(undo, *gone: str):
    """A teardown that treats only the resource's own not-found codes as already done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _drain_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete the function's log group until three reads in a row find it gone."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _refusal(fn):
    """(code, message) of a call AWS must refuse; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _make_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_guarded(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY),
                            "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """CreateFunction, retrying only while the new role cannot yet be assumed by Lambda."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": _zip_bytes()}, Timeout=10, MemorySize=128,
                Environment={"Variables": {"MARK": "first"}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                    "cannot be assumed" not in msg) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _call(lam, name: str, qualifier: str):
    """Synchronous invoke; a just-created alias may answer not-found until it propagates."""
    for attempt in range(10):
        try:
            resp = lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=b"{}")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier!r} answered {resp['StatusCode']!r} with {body!r}")
    return resp["ExecutedVersion"], body


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An alias qualifier is matched with its letter case: invoking LIVE when only live exists is
    refused as not found, and once an alias LIVE exists the same invoke runs it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-aliascase-")

    role_arn = _make_role(ctx, iam, name)
    ctx.on_cleanup(lambda: _drain_log_group(logs, f"/aws/lambda/{name}"))
    fn_arn = _make_function(ctx, lam, name, role_arn)
    assert re.fullmatch(
        rf"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        fn_arn), f"CreateFunction returned a FunctionArn not of the function form: {fn_arn!r}"

    version = lam.publish_version(FunctionName=name)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    lam.create_alias(FunctionName=name, Name="live", FunctionVersion=version)
    ctx.on_cleanup(_guarded(lambda: lam.delete_alias(FunctionName=name, Name="live"),
                            "ResourceNotFoundException"))

    executed, body = _call(lam, name, "live")
    assert (executed, body) == (version, {"mark": "first", "version": version}), (
        f"alias live ran version {executed!r} returning {body!r}; expected version {version!r}")

    got = _refusal(lambda: lam.invoke(FunctionName=name, Qualifier="LIVE", Payload=b"{}"))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:LIVE"), (
        f"invoke with qualifier LIVE while only live exists answered {got!r}")
    got = _refusal(lambda: lam.get_alias(FunctionName=name, Name="LIVE"))
    assert got == ("ResourceNotFoundException", f"Cannot find alias arn: {fn_arn}:LIVE"), (
        f"GetAlias LIVE while only live exists answered {got!r}")
    names = sorted(a["Name"] for page in lam.get_paginator("list_aliases").paginate(
        FunctionName=name) for a in page["Aliases"])
    assert names == ["live"], f"aliases after the refused invoke: {names!r}"

    lam.update_function_configuration(FunctionName=name,
                                      Environment={"Variables": {"MARK": "second"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    second = lam.publish_version(FunctionName=name)["Version"]
    assert second == "2", f"the second published version is {second!r}, expected '2'"
    lam.create_alias(FunctionName=name, Name="LIVE", FunctionVersion=second)
    ctx.on_cleanup(_guarded(lambda: lam.delete_alias(FunctionName=name, Name="LIVE"),
                            "ResourceNotFoundException"))

    executed, body = _call(lam, name, "LIVE")
    assert (executed, body) == (second, {"mark": "second", "version": second}), (
        f"alias LIVE ran version {executed!r} returning {body!r}; expected version {second!r}")
    executed, body = _call(lam, name, "live")
    assert (executed, body["mark"]) == (version, "first"), (
        f"alias live moved to version {executed!r} ({body!r}) after LIVE was created")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
