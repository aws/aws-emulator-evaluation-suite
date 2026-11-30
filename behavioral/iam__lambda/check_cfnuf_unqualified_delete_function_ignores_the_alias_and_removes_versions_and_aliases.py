"""cfnuf-unqualified-delete-function-ignores-the-alias-and-removes-versions-and-aliases."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-unqualified-delete-function-ignores-the-alias-and-removes-versions-and-aliases"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteFunction without a Qualifier is not blocked by an alias on version 1: it removes the
    function, its versions and its aliases, so a function recreated under the name has neither.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteFunction.html
    """
    lam = ctx.client("lambda")
    fn, role = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    alias = lam.get_alias(FunctionName=fn, Name=_ALIAS)
    assert alias["FunctionVersion"] == "1", f"the alias should point at version 1, got {alias!r}"

    lam.delete_function(FunctionName=fn)
    got = _error(lambda: lam.get_function(FunctionName=fn, Qualifier="1"))
    version_gone = ("ResourceNotFoundException", f"Function not found: {fn_arn}:1")
    assert got == version_gone, f"version 1 of the deleted function answered {got!r}, expected {version_gone!r}"
    got = _error(lambda: lam.get_alias(FunctionName=fn, Name=_ALIAS))
    expected = ("ResourceNotFoundException", f"Cannot find alias arn: {fn_arn}:{_ALIAS}")
    assert got == expected, f"the deleted function's alias answered {got!r}, expected {expected!r}"

    # A mutation naming the dead function's alias also fails, not just the read (B9's third
    # beat): UpdateAlias checks FunctionVersion against the same qualified ARN as GetFunction.
    mutate_got = _error(lambda: lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="1"))
    assert mutate_got == version_gone, (
        f"updating the deleted function's alias answered {mutate_got!r}, expected {version_gone!r}")

    # The name is reusable, and the new function inherits none of the old versions or aliases.
    _create(ctx, fn, role)
    versions = [v["Version"] for v in lam.list_versions_by_function(FunctionName=fn)["Versions"]]
    assert versions == ["$LATEST"], f"the recreated function lists versions {versions!r}, expected only $LATEST"
    aliases = lam.list_aliases(FunctionName=fn)["Aliases"]
    assert aliases == [], f"the recreated function lists aliases {[a['Name'] for a in aliases]!r}, expected none"
    got = _error(lambda: lam.get_alias(FunctionName=fn, Name=_ALIAS))
    assert got == expected, f"the recreated function's {_ALIAS} alias answered {got!r}, expected {expected!r}"


_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"
_ALIAS = "LATEST"
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]})


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.py", _SRC)
    return buf.getvalue()


def _quiet(fn, what: str) -> None:
    """A teardown step: NotFound means already gone; any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if "NotFound" in code or "NoSuchEntity" in code:
            return
        raise

def _function(ctx, tok: str) -> tuple[str, str]:
    """A function whose role carries no policy, published as version 1 with an alias LATEST on it."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": "sim2real:managed", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=tok), f"role {tok}"))
    fn = f"{tok}-fn"
    _create(ctx, fn, role)
    ver = lam.publish_version(FunctionName=fn)["Version"]
    assert ver == "1", f"the first PublishVersion returned {ver!r}"
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="1")
    return fn, role


def _create(ctx, fn: str, role: str) -> None:
    """CreateFunction, retried only while a fresh role is not yet assumable; deleted on cleanup."""
    lam = ctx.client("lambda")

    def create():
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.11", Handler="index.handler",
                                Role=role, Code={"ZipFile": _zip()},
                                Tags={"sim2real:managed": "true"})
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assumed" in str(exc):
                return False
            raise
    _poll(create, bool, timeout_s=90.0, interval_s=4.0, description=f"role for {fn} assumable by Lambda")
    ctx.on_cleanup(lambda: _quiet(lambda: lam.delete_function(FunctionName=fn), f"function {fn}"))
    _settled(ctx, fn)


def _settled(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    return _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                 lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
                 timeout_s=120.0, description=f"{fn} Active and settled")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
