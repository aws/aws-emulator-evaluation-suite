"""create-alias-function-name-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-function-name-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "def handler(event, context):\n"
    "    return {'served_by': context.invoked_function_arn.rsplit(':', 1)[-1]}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_LOGS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_NAME_PATTERN = (
    r"(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:)?"
    r"(\d{12}:)?(function:)?([a-zA-Z0-9-_]+)(:(\$LATEST|[a-zA-Z0-9-_]+))?"
)


def _teardown(undo, *not_found: str):
    """A cleanup that treats only ``not_found`` codes as already gone and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-alias-pat-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGS_POLICY), "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))  # IAM propagation exposes no condition to poll
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(lam, name: str) -> None:
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateAlias refuses a FunctionName outside the function-name pattern and creates nothing,
    while the partial-ARN form of the same function is accepted and the alias routes invokes.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-alias-pat-")
    alias = "live"

    role_arn = _execution_role(ctx)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn)
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version was {version!r}, expected '1'"

    dotted = f"{fn}.prod"
    got = _refusal(lambda: lam.create_alias(FunctionName=dotted, Name=alias, FunctionVersion=version))
    expected_msg = (
        f"1 validation error detected: Value '{dotted}' at 'functionName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_NAME_PATTERN}"
    )
    assert got == ("ValidationException", expected_msg), (
        f"a FunctionName containing '.' gave {got!r}"
    )

    names = [a["Name"] for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn)
             for a in page["Aliases"]]
    assert names == [], f"the refused CreateAlias still left aliases {names!r} on the function"

    partial = f"{ctx.account}:function:{fn}"
    made = lam.create_alias(FunctionName=partial, Name=alias, FunctionVersion=version)
    assert made["AliasArn"] == (
        f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{alias}"
    ), f"the alias ARN has an unexpected shape: {made['AliasArn'].rsplit(':', 2)[-2:]!r}"

    read = lam.get_alias(FunctionName=fn, Name=alias)
    assert (read["Name"], read["FunctionVersion"]) == (alias, version), (
        f"GetAlias returned name/version {(read['Name'], read['FunctionVersion'])!r}"
    )

    out = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=b"{}")
    assert out.get("FunctionError") is None, f"the alias invoke failed: {out['Payload'].read()!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"served_by": alias}, f"an invoke through the alias returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
