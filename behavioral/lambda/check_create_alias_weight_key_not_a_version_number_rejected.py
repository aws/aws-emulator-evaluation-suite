"""create-alias-weight-key-not-a-version-number-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-alias-weight-key-not-a-version-number-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _source(label: str) -> str:
    return f"def handler(event, context):\n    return {{'build': {label!r}}}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _zip(label: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _source(label))
    return buf.getvalue()


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-aliaskey-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _create_with_role_retry(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _alias_names(lam, fn: str) -> set[str]:
    names: set[str] = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn):
        names.update(a["Name"] for a in page["Aliases"])
    return names


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateAlias refuses a traffic-shifting weight keyed by a non-numeric version and creates no
    alias, while the same weight keyed by the version number routes the alias's invocations to it.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _own_role(ctx)
    fn = ctx.unique_name("sim2real-aliaskey-")

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_with_role_retry(lam, FunctionName=fn, Runtime="python3.13", Role=role,
                            Handler="app.handler", Code={"ZipFile": _zip("first")},
                            Timeout=10, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
        WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    v1 = lam.publish_version(FunctionName=fn)["Version"]
    lam.update_function_code(FunctionName=fn, ZipFile=_zip("second"))
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
        WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    v2 = lam.publish_version(FunctionName=fn)["Version"]
    assert (v1, v2) == ("1", "2"), f"published versions were {(v1, v2)!r}, expected ('1', '2')"

    refused = ctx.unique_name("sim2real-nokey-")[:60]
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=refused),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_alias(
        FunctionName=fn, Name=refused, FunctionVersion="2",
        RoutingConfig={"AdditionalVersionWeights": {"$LATEST": 1.0}}))
    expected = ("ValidationException",
                "1 validation error detected: Value '{$LATEST=1.0}' at "
                "'routingConfig.additionalVersionWeights' failed to satisfy constraint: Map keys "
                "must satisfy constraint: [Member must have length less than or equal to 1024, "
                "Member must have length greater than or equal to 1, Member must satisfy regular "
                "expression pattern: [0-9]+]")
    assert got == expected, f"a '$LATEST' weight key gave {got!r}, expected {expected!r}"

    accepted = ctx.unique_name("sim2real-numkey-")[:60]
    lam.create_alias(FunctionName=fn, Name=accepted, FunctionVersion="2",
                     RoutingConfig={"AdditionalVersionWeights": {"1": 1.0}})
    ctx.on_cleanup(_teardown(lambda: lam.delete_alias(FunctionName=fn, Name=accepted),
                             "ResourceNotFoundException"))

    names = _alias_names(lam, fn)
    assert refused not in names, "the refused CreateAlias still left an alias in ListAliases"
    assert accepted in names, "the accepted alias is missing from ListAliases"

    alias = lam.get_alias(FunctionName=fn, Name=accepted)
    assert alias["FunctionVersion"] == "2", f"alias points at {alias['FunctionVersion']!r}"
    weights = alias["RoutingConfig"]["AdditionalVersionWeights"]
    assert weights == {"1": 1.0}, f"alias stored weights {weights!r}, expected {{'1': 1.0}}"

    for _ in range(3):
        out = lam.invoke(FunctionName=fn, Qualifier=accepted, Payload=b"{}")
        body = json.loads(out["Payload"].read())
        assert (out["ExecutedVersion"], body) == ("1", {"build": "first"}), (
            f"a full weight on version 1 ran version {out['ExecutedVersion']!r} with {body!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
