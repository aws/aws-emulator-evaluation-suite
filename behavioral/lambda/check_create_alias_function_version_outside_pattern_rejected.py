"""create-alias-function-version-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-function-version-outside-pattern-rejected"
GROUP = "aliases"
SERVICES = ["lambda"]

_RUNTIME = "python3.13"
_VERSION_PATTERN = r"(\$LATEST(\.PUBLISHED)?|[0-9]+)"
_HANDLER_SRC = (
    "def handler(event, context):\n"
    "    return {'version': context.function_version}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER_SRC)
    return buf.getvalue()


def _executed_version(lam, fn: str, qualifier: str) -> str:
    out = lam.invoke(FunctionName=fn, Qualifier=qualifier, Payload=b"{}")
    assert "FunctionError" not in out, f"invoking {qualifier!r} errored: {out['Payload'].read()[:300]!r}"
    return json.loads(out["Payload"].read())["version"]


def _alias_names(lam, fn: str) -> set[str]:
    pages = lam.get_paginator("list_aliases").paginate(FunctionName=fn)
    return {a["Name"] for page in pages for a in page["Aliases"]}


def _make_role(ctx, iam, name: str) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "cannot be assumed" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateAlias points an alias at a published number or $LATEST and invocations through it run
    that version, while a FunctionVersion outside the version pattern is refused and no alias exists.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam, ctx.unique_name("sim2real-lafv-role-"))
    fn = ctx.unique_name("sim2real-lafv-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_with_role_retry(
        lam, FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package()}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    published = lam.publish_version(FunctionName=fn)["Version"]
    assert published == "1", f"the first published version was {published!r}, expected '1'"

    pinned = lam.create_alias(FunctionName=fn, Name="pinned", FunctionVersion=published)
    assert pinned["FunctionVersion"] == "1", f"alias 'pinned' recorded {pinned['FunctionVersion']!r}"
    tracking = lam.create_alias(FunctionName=fn, Name="tracking", FunctionVersion="$LATEST")
    assert tracking["FunctionVersion"] == "$LATEST", (
        f"alias 'tracking' recorded {tracking['FunctionVersion']!r}, expected '$LATEST'"
    )
    assert _executed_version(lam, fn, "pinned") == "1", "alias 'pinned' did not run version 1"
    assert _executed_version(lam, fn, "tracking") == "$LATEST", "alias 'tracking' did not run $LATEST"

    for alias, bad in (("lettered", "v1"), ("lowercase", "$latest")):
        code, msg = _refusal(lambda a=alias, b=bad: lam.create_alias(
            FunctionName=fn, Name=a, FunctionVersion=b,
        ))
        expected = (
            f"1 validation error detected: Value '{bad}' at 'functionVersion' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_VERSION_PATTERN}"
        )
        assert (code, msg) == ("ValidationException", expected), (
            f"FunctionVersion {bad!r} gave {(code, msg)!r}, expected ValidationException {expected!r}"
        )
        gone = _refusal(lambda a=alias: lam.get_alias(FunctionName=fn, Name=a))
        assert gone == (
            "ResourceNotFoundException",
            f"Cannot find alias arn: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:{alias}",
        ), f"the refused alias {alias!r} is readable: {gone!r}"

    names = _alias_names(lam, fn)
    assert names == {"pinned", "tracking"}, f"ListAliases returned {sorted(names)!r}, expected pinned and tracking"
    assert _executed_version(lam, fn, "pinned") == "1", "alias 'pinned' stopped running version 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
