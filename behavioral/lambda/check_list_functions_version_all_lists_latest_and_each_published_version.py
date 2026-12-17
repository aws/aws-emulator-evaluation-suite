"""list-functions-version-all-lists-latest-and-each-published-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-functions-version-all-lists-latest-and-each-published-version"
GROUP = "versions"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}

_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _own_entries(lam, fn: str, **kwargs) -> list[dict]:
    """Every ListFunctions entry naming ``fn``, across all pages."""
    found = []
    for page in lam.get_paginator("list_functions").paginate(**kwargs):
        found.extend(f for f in page["Functions"] if f["FunctionName"] == fn)
    return found


def _poll(read, done, *, budget_s: float = 60.0):
    """``read()`` until ``done(value)``; raises naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {value!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFunctions with FunctionVersion=ALL returns $LATEST and each published version with its
    qualified ARN and publish-time description, the default listing only $LATEST, and a deleted
    version leaves the listing and reads as not found.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctions.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-lv-role-")
    fn = ctx.unique_name("sim2real-lv-fn-")

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    created = _create_function(
        lam,
        FunctionName=fn,
        Runtime="python3.13",
        Role=role["Arn"],
        Handler="app.handler",
        Code={"ZipFile": _zip_bytes()},
        Description="first cut",
        Timeout=10,
        MemorySize=128,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    unqualified = created["FunctionArn"]
    assert unqualified == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}", (
        f"CreateFunction returned an ARN of unexpected shape: {unqualified!r}"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )

    v1 = lam.publish_version(FunctionName=fn)
    assert v1["Version"] == "1", f"first PublishVersion minted {v1['Version']!r}, expected '1'"

    lam.update_function_configuration(FunctionName=fn, Description="second cut")
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    v2 = lam.publish_version(FunctionName=fn)
    assert v2["Version"] == "2", f"second PublishVersion minted {v2['Version']!r}, expected '2'"

    want = {"$LATEST", "1", "2"}
    listed = _poll(
        lambda: _own_entries(lam, fn, FunctionVersion="ALL"),
        lambda entries: {e["Version"] for e in entries} == want,
    )
    by_version = {e["Version"]: e for e in listed}
    assert len(listed) == 3, (
        f"FunctionVersion=ALL listed {len(listed)} entries for the function, expected 3: "
        f"{sorted(e['Version'] for e in listed)!r}"
    )
    for version in ("1", "2"):
        arn = by_version[version]["FunctionArn"]
        assert arn == f"{unqualified}:{version}", (
            f"version {version} was listed with ARN {arn!r}, expected the unqualified ARN + ':{version}'"
        )
    latest_arn = by_version["$LATEST"]["FunctionArn"]
    assert latest_arn == f"{unqualified}:$LATEST", (
        f"$LATEST was listed with ARN {latest_arn!r}, expected the unqualified ARN + ':$LATEST'"
    )
    descriptions = {v: by_version[v]["Description"] for v in sorted(want)}
    assert descriptions == {"$LATEST": "second cut", "1": "first cut", "2": "second cut"}, (
        f"descriptions per listed version were {descriptions!r}; version 1 must keep 'first cut'"
    )

    default = _own_entries(lam, fn)
    assert [e["Version"] for e in default] == ["$LATEST"], (
        f"a listing without FunctionVersion returned versions {[e['Version'] for e in default]!r} "
        "for the function, expected only ['$LATEST']"
    )
    assert default[0]["FunctionArn"] == unqualified, (
        f"the default listing's entry carries ARN {default[0]['FunctionArn']!r}, "
        "expected the unqualified function ARN"
    )

    lam.delete_function(FunctionName=fn, Qualifier="1")
    after = _poll(
        lambda: _own_entries(lam, fn, FunctionVersion="ALL"),
        lambda entries: {e["Version"] for e in entries} == {"$LATEST", "2"},
    )
    assert sorted(e["Version"] for e in after) == ["$LATEST", "2"], (
        f"after deleting version 1 the listing holds {sorted(e['Version'] for e in after)!r}"
    )
    got = _refusal(lambda: lam.get_function_configuration(FunctionName=fn, Qualifier="1"))
    assert got == ("ResourceNotFoundException", f"Function not found: {unqualified}:1"), (
        f"reading the deleted version answered {got!r}"
    )
    alias = ctx.unique_name("sim2real-lv-al-")
    got = _refusal(lambda: lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion="1"))
    assert got == ("ResourceNotFoundException", f"Function not found: {unqualified}:1"), (
        f"aliasing the deleted version answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
