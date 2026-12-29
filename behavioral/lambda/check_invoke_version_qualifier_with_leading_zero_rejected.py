"""invoke-version-qualifier-with-leading-zero-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-version-qualifier-with-leading-zero-rejected"
GROUP = "version-routing"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_CODE = (
    "import os\n"
    "def lambda_handler(event, context):\n"
    "    return [context.function_version, os.environ['STAMP']]\n"
)


def _artifact() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _CODE)
    return raw.getvalue()


def _cleanup_call(undo, *missing: str):
    """Teardown that returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _remove_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete the group, then keep reading until it has stayed gone for three reads."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while misses < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
        if misses < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name!r} was recreated for {budget_s}s")
            time.sleep(2)


def _rejection(fn):
    """(code, message) AWS answered; a call that succeeds raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused; it returned {out!r}")


def _exec_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_call(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_cleanup_call(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


def _deploy(ctx, lam, name: str, role_arn: str) -> str:
    """CreateFunction; only the documented not-yet-assumable role refusal is retried."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.lambda_handler",
                Role=role_arn, Code={"ZipFile": _artifact()}, Timeout=10, MemorySize=128,
                Environment={"Variables": {"STAMP": "one"}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            said = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                    "cannot be assumed" not in said) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_cleanup_call(lambda: lam.delete_function(FunctionName=name),
                                 "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _first_invoke(lam, name: str, qualifier: str):
    """Invoke a just-published version, retrying only its not-yet-visible not-found answer."""
    for attempt in range(10):
        try:
            return lam.invoke(FunctionName=name, Qualifier=qualifier, Payload=b"{}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"invoke of {name}:{qualifier} never returned")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A version qualifier is matched as written: with version 1 published, qualifier 1 runs it while
    01 is refused as not found, and $LATEST keeps running the unpublished code.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-verzero-")

    role_arn = _exec_role(ctx, iam, name)
    ctx.on_cleanup(lambda: _remove_log_group(logs, f"/aws/lambda/{name}"))
    fn_arn = _deploy(ctx, lam, name, role_arn)
    assert re.fullmatch(
        rf"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        fn_arn), f"CreateFunction returned a FunctionArn not of the function form: {fn_arn!r}"

    version = lam.publish_version(FunctionName=name)["Version"]
    assert version == "1", f"the first published version is {version!r}, expected '1'"
    lam.update_function_configuration(FunctionName=name,
                                      Environment={"Variables": {"STAMP": "two"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ok = _first_invoke(lam, name, "1")
    body = json.loads(ok["Payload"].read())
    assert (ok["ExecutedVersion"], body) == ("1", ["1", "one"]), (
        f"qualifier 1 ran {ok['ExecutedVersion']!r} returning {body!r}")

    got = _rejection(lambda: lam.invoke(FunctionName=name, Qualifier="01", Payload=b"{}"))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:01"), (
        f"invoke with qualifier 01 answered {got!r}")

    head = lam.invoke(FunctionName=name, Payload=b"{}")
    body = json.loads(head["Payload"].read())
    assert (head["ExecutedVersion"], body) == ("$LATEST", ["$LATEST", "two"]), (
        f"an unqualified invoke ran {head['ExecutedVersion']!r} returning {body!r}")

    versions = sorted(v["Version"] for page in lam.get_paginator("list_versions_by_function")
                      .paginate(FunctionName=name) for v in page["Versions"])
    assert versions == ["$LATEST", "1"], f"versions after the refused invoke: {versions!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
