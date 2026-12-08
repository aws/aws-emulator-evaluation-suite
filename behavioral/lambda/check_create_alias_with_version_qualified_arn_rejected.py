"""create-alias-with-version-qualified-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-with-version-qualified-arn-rejected"
GROUP = "versions-and-aliases"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_SRC = "def handler(event, context):\n    return {'version': context.function_version}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SRC)
    return buf.getvalue()


def _alias_names(lam, name: str) -> set:
    names: set = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=name):
        names.update(a["Name"] for a in page["Aliases"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateAlias addressed by a version-qualified function ARN is refused and creates nothing;
    the same alias addressed by the unqualified ARN is created and invokes its version.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-alias-arn-")
    role_name = ctx.unique_name("sim2real-alias-arn-role-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    delay = 2.0
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    deadline = time.monotonic() + 120
    while lam.get_function_configuration(FunctionName=fn).get("State") != "Active":
        assert time.monotonic() < deadline, "function never reached Active within 120 s"
        time.sleep(2)
    version = lam.publish_version(FunctionName=fn)["Version"]

    got = _error(lambda: lam.create_alias(
        FunctionName=f"{fn_arn}:{version}", Name="stable", FunctionVersion=version))
    assert got == ("InvalidParameterValueException", (
        "The derived qualifier from the function name does not match the specified qualifier."
    )), (
        f"CreateAlias on the version-qualified ARN answered {got!r}"
    )
    assert "stable" not in _alias_names(lam, fn), "the refused CreateAlias left an alias behind"

    created = lam.create_alias(FunctionName=fn_arn, Name="stable", FunctionVersion=version)
    assert created["AliasArn"] == f"{fn_arn}:stable", (
        f"alias ARN ends {created['AliasArn'].rsplit(':', 1)[-1]!r}, expected 'stable'"
    )
    assert created["FunctionVersion"] == version, (
        f"alias points at {created['FunctionVersion']!r}, expected {version!r}"
    )
    resp = lam.invoke(FunctionName=fn, Qualifier="stable", Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert resp.get("ExecutedVersion") == version and body == {"version": version}, (
        f"invoking the alias ran version {resp.get('ExecutedVersion')!r} answering {body!r}, "
        f"expected {version!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
