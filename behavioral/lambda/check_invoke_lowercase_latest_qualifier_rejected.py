"""invoke-lowercase-latest-qualifier-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-lowercase-latest-qualifier-rejected"
GROUP = "version-routing"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = (
    "import os\n"
    "def entry(event, context):\n"
    "    return {'ran': context.function_version, 'tag': os.environ['TAG'],\n"
    "            'echo': event.get('nonce')}\n"
)


def _bundle() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _HANDLER)
    return out.getvalue()


def _safe_delete(undo, *not_found: str):
    """Teardown raising on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _purge_logs(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete a log group repeatedly until three reads in a row no longer list it."""
    deadline = time.monotonic() + budget_s
    gone = 0
    while gone < 3:
        page = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in page):
            gone = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            gone += 1
        if gone < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{name!r} reappeared throughout {budget_s}s")
            time.sleep(2)


def _denial(fn):
    """(code, message) of a call that must fail; success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected but the call returned {out!r}")


def _lambda_role(ctx, iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_safe_delete(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_safe_delete(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))
    return arn


def _new_function(ctx, lam, name: str, role_arn: str) -> str:
    """CreateFunction, retried only while Lambda cannot yet assume the fresh role."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="fn.entry", Role=role_arn,
                Code={"ZipFile": _bundle()}, Timeout=10, MemorySize=128,
                Environment={"Variables": {"TAG": "published"}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            reason = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                    "cannot be assumed" not in reason) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_safe_delete(lambda: lam.delete_function(FunctionName=name),
                                "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """The $LATEST qualifier is matched with its letter case: $latest is refused as not found, while
    $LATEST runs the unpublished code and the published version keeps its own.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-latestcase-")

    role_arn = _lambda_role(ctx, iam, name)
    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{name}"))
    fn_arn = _new_function(ctx, lam, name, role_arn)
    assert re.fullmatch(
        rf"arn:aws:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}",
        fn_arn), f"CreateFunction returned a FunctionArn not of the function form: {fn_arn!r}"
    published = lam.publish_version(FunctionName=name)["Version"]
    assert published == "1", f"the first published version is {published!r}, expected '1'"
    lam.update_function_configuration(FunctionName=name,
                                      Environment={"Variables": {"TAG": "head"}})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    nonce = ctx.unique_name("n-")
    payload = json.dumps({"nonce": nonce}).encode()
    head = lam.invoke(FunctionName=name, Qualifier="$LATEST", Payload=payload)
    body = json.loads(head["Payload"].read())
    assert head["ExecutedVersion"] == "$LATEST" and body == {
        "ran": "$LATEST", "tag": "head", "echo": nonce}, (
        f"qualifier $LATEST ran {head['ExecutedVersion']!r} returning {body!r}")

    got = _denial(lambda: lam.invoke(FunctionName=name, Qualifier="$latest", Payload=payload))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}:$latest"), (
        f"invoke with qualifier $latest answered {got!r}")

    pinned = lam.invoke(FunctionName=name, Qualifier=published, Payload=payload)
    body = json.loads(pinned["Payload"].read())
    assert pinned["ExecutedVersion"] == published and body == {
        "ran": published, "tag": "published", "echo": nonce}, (
        f"version {published!r} ran {pinned['ExecutedVersion']!r} returning {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
