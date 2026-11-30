"""deleted-alias-reads-as-not-found-and-its-name-is-reusable."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-alias-reads-as-not-found-and-its-name-is-reusable"
GROUP = "aliases"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return 'alias-target'\n"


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


def _refused(call):
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        out = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _assumable_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-alias-del-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read misses it, so its role outlives it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for _ in range(15):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} is still readable after its delete")


def _alias_names(lam, fn: str) -> set[str]:
    names: set[str] = set()
    for page in lam.get_paginator("list_aliases").paginate(FunctionName=fn):
        names.update(a["Name"] for a in page["Aliases"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteAlias, GetAlias and UpdateAlias on that alias are refused 404 while a sibling
    alias still resolves, and CreateAlias may reuse the deleted name.
    """
    lam = ctx.client("lambda")
    role_arn = _assumable_role(ctx, ctx.client("iam"))
    fn = ctx.unique_name("sim2real-alias-del-fn-")
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="app.handler", Code={"ZipFile": _package()},
                                Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "") and attempt < 9):
                time.sleep(min(2 ** attempt, 10))
                continue
            raise
    ctx.on_cleanup(lambda: _delete_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    version = lam.publish_version(FunctionName=fn)["Version"]

    doomed = "retiring"
    sibling = "staying"
    for alias in (doomed, sibling):
        lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion=version)
        ctx.on_cleanup(_teardown(lambda a=alias: lam.delete_alias(FunctionName=fn, Name=a),
                                 "ResourceNotFoundException"))
    before = lam.get_alias(FunctionName=fn, Name=doomed)
    assert before["FunctionVersion"] == version, (
        f"alias read before delete points at {before['FunctionVersion']!r}, not {version!r}")
    alias_arn = before["AliasArn"]

    lam.delete_alias(FunctionName=fn, Name=doomed)

    want = ("ResourceNotFoundException", 404, f"Cannot find alias arn: {alias_arn}")
    deadline = time.monotonic() + 30
    got = None
    while time.monotonic() < deadline:
        try:
            lam.get_alias(FunctionName=fn, Name=doomed)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"],
                   exc.response["ResponseMetadata"]["HTTPStatusCode"],
                   exc.response["Error"].get("Message", ""))
            break
        time.sleep(2)
    assert got == want, f"GetAlias after DeleteAlias: expected {want!r}, got {got!r}"

    got = _refused(lambda: lam.update_alias(FunctionName=fn, Name=doomed, Description="late"))
    want = ("ResourceNotFoundException", 404, f"Alias not found: {alias_arn}")
    assert got == want, f"UpdateAlias on the deleted alias: expected {want!r}, got {got!r}"

    kept = lam.get_alias(FunctionName=fn, Name=sibling)
    assert kept["FunctionVersion"] == version, (
        f"the sibling alias must still resolve to {version!r}, got {kept['FunctionVersion']!r}")
    names = _alias_names(lam, fn)
    assert sibling in names and doomed not in names, (
        f"ListAliases must keep only the sibling; it named {sorted(names)!r}")

    reborn = lam.create_alias(FunctionName=fn, Name=doomed, FunctionVersion="$LATEST")
    assert reborn["AliasArn"] == alias_arn, (
        f"the recreated alias must carry the deleted alias's ARN; got one of length "
        f"{len(reborn['AliasArn'])}")
    again = lam.get_alias(FunctionName=fn, Name=doomed)
    assert again["FunctionVersion"] == "$LATEST", (
        f"the recreated alias must point at the new target, got {again['FunctionVersion']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
