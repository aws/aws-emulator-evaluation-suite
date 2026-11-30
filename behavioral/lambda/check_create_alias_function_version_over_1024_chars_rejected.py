"""create-alias-function-version-over-1024-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-function-version-over-1024-chars-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = (
    "def handler(event, context):\n"
    "    return {'served_by': context.function_version}\n"
)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-aliasver-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs):
    """CreateFunction, retrying only the not-yet-assumable role refusal of a fresh role."""
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 16))  # IAM propagation exposes no condition to poll
    raise AssertionError("the new execution role never became assumable by Lambda")


def _alias_names(lam, fn: str) -> set:
    names = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn):
        names.update(a["Name"] for a in page["Aliases"])
    return names


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateAlias refuses a FunctionVersion of 1025 characters and creates no alias, a
    1024-character version passes validation to a not-found, and an alias on version 1 serves it.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx)
    fn = ctx.unique_name("sim2real-behav-aliasver-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="main.handler",
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first published version was {version!r}"
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    bad_alias = "oversized"
    over = "1" * 1025
    refused = _refusal(
        lambda: lam.create_alias(FunctionName=fn, Name=bad_alias, FunctionVersion=over)
    )
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'functionVersion' failed to satisfy "
        "constraint: Member must have length less than or equal to 1024",
    ), f"a 1025-character FunctionVersion was answered with {refused[0]!r}: {refused[1][:300]!r}"

    at_limit = "1" * 1024
    unknown = _refusal(
        lambda: lam.create_alias(FunctionName=fn, Name=bad_alias, FunctionVersion=at_limit)
    )
    assert unknown == (
        "ResourceNotFoundException",
        f"Function not found: {fn_arn}:{at_limit}",
    ), f"a 1024-character unknown version was answered with {unknown[0]!r}: {unknown[1][:300]!r}"

    absent = _refusal(lambda: lam.get_alias(FunctionName=fn, Name=bad_alias))
    assert absent == (
        "ResourceNotFoundException",
        f"Cannot find alias arn: {fn_arn}:{bad_alias}",
    ), f"after both refusals, GetAlias answered {absent!r}"

    good_alias = "live"
    made = lam.create_alias(FunctionName=fn, Name=good_alias, FunctionVersion=version)
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=good_alias),
                             "ResourceNotFoundException"))
    assert made["FunctionVersion"] == "1", f"the alias points at {made['FunctionVersion']!r}"
    assert _alias_names(lam, fn) == {good_alias}, (
        f"ListAliases holds {sorted(_alias_names(lam, fn))!r}, expected only {good_alias!r}"
    )

    out = lam.invoke(FunctionName=fn, Qualifier=good_alias, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the alias invocation failed: {body!r}"
    assert body == {"served_by": "1"}, f"the alias was served by {body!r}, expected version 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
