"""deleted-alias-get-invoke-and-update-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-alias-get-invoke-and-update-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = "def main(event, context):\n    return {'pong': event.get('ping')}\n"


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _ignore_missing(undo, *codes: str):
    def wrapped() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return wrapped


def _purge_logs(logs, group: str, window_s: float = 150.0) -> None:
    """Re-delete ``group`` until it stays absent for three reads; raise when the window runs out."""
    deadline = time.monotonic() + window_s
    absent_reads = 0
    while absent_reads < 3:
        names = [g["logGroupName"]
                 for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
        if group in names:
            absent_reads = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent_reads += 1
        if absent_reads < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{group} still recreated after {window_s}s")
            time.sleep(5)


def _function(ctx, lam, iam, logs) -> str:
    role_name = ctx.unique_name("sim2real-delalias-r-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_LOGS_POLICY),
        "NoSuchEntity",
    ))

    name = ctx.unique_name("sim2real-delalias-f-")
    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.main", Code={"ZipFile": _package()},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            msg = exc.response["Error"]["Message"]
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the freshly created execution role")
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _alias_names(lam, fn: str) -> set:
    pages = lam.get_paginator("list_aliases").paginate(FunctionName=fn)
    return {a["Name"] for page in pages for a in page["Aliases"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Once DeleteAlias returns, GetAlias, Invoke and UpdateAlias on that alias answer 404
    ResourceNotFoundException, the version it pointed at still runs, and the name is reusable.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, lam, ctx.client("iam"), ctx.client("logs"))
    version = lam.publish_version(FunctionName=fn)["Version"]

    alias = "stable"
    alias_arn = lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)["AliasArn"]
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                                   "ResourceNotFoundException"))

    before = lam.get_alias(FunctionName=fn, Name=alias)
    assert before["FunctionVersion"] == version, (
        f"live alias points at {before['FunctionVersion']!r}, expected {version!r}"
    )
    live = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=json.dumps({"ping": 1}))
    assert json.loads(live["Payload"].read()) == {"pong": 1}, "the live alias did not run the handler"
    assert live["ExecutedVersion"] == version, (
        f"live alias executed {live['ExecutedVersion']!r}, expected {version!r}"
    )

    lam.delete_alias(FunctionName=fn, Name=alias)

    got = _refusal(lambda: lam.get_alias(FunctionName=fn, Name=alias))
    assert got == ("ResourceNotFoundException", f"Cannot find alias arn: {alias_arn}"), (
        f"GetAlias after DeleteAlias answered {got!r}"
    )
    try:
        lam.get_alias(FunctionName=fn, Name=alias)
    except ClientError as exc:
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 404, f"GetAlias on the deleted alias returned HTTP {status}, expected 404"
    else:
        raise AssertionError("GetAlias on the deleted alias succeeded on a second read")

    invoked = _refusal(lambda: lam.invoke(FunctionName=fn, Qualifier=alias, Payload=b"{}"))
    assert invoked == ("ResourceNotFoundException", f"Function not found: {alias_arn}"), (
        f"Invoke through the deleted alias answered {invoked!r}"
    )
    updated = _refusal(lambda: lam.update_alias(FunctionName=fn, Name=alias, Description="x"))
    assert updated == ("ResourceNotFoundException", f"Alias not found: {alias_arn}"), (
        f"UpdateAlias on the deleted alias answered {updated!r}"
    )
    assert alias not in _alias_names(lam, fn), "ListAliases still lists the deleted alias"

    direct = lam.invoke(FunctionName=fn, Qualifier=version, Payload=json.dumps({"ping": 2}))
    assert json.loads(direct["Payload"].read()) == {"pong": 2}, (
        "the version the deleted alias pointed at no longer runs"
    )

    again = lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
    assert again["AliasArn"] == alias_arn, "the recreated alias did not reuse the same ARN"
    restored = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=json.dumps({"ping": 3}))
    assert json.loads(restored["Payload"].read()) == {"pong": 3}, (
        "the recreated alias does not route invocations"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
