"""cfnuf-alias-routing-to-a-missing-or-its-own-version-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-alias-routing-to-a-missing-or-its-own-version-rejected"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateAlias refuses a RoutingConfig naming a missing version (ResourceNotFoundException) or
    the alias's own primary version (InvalidParameterValueException), creating no alias either way;
    the same RoutingConfig naming a real second version is accepted and round-trips.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))

    code, msg = _error(lambda: lam.create_alias(
        FunctionName=fn, Name="missing", FunctionVersion="1",
        RoutingConfig={"AdditionalVersionWeights": {"593": 0.1}}))
    assert code == "ResourceNotFoundException", f"routing to missing version 593 was answered {code!r}: {msg!r}"
    expected_missing = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:593"
    assert msg == expected_missing, f"missing-version refusal message: {msg!r}"
    names = {a["Name"] for a in lam.list_aliases(FunctionName=fn)["Aliases"]}
    assert "missing" not in names, f"the refused CreateAlias left an alias: {sorted(names)!r}"

    code, msg = _error(lambda: lam.create_alias(
        FunctionName=fn, Name="own", FunctionVersion="1",
        RoutingConfig={"AdditionalVersionWeights": {"1": 0.1}}))
    assert code == "InvalidParameterValueException", (
        f"routing to the alias's own version 1 was answered {code!r}: {msg!r}")
    expected_own = (
        "Invalid function version 1. Function version 1 is already included in routing configuration.")
    assert msg == expected_own, f"own-version refusal message: {msg!r}"
    names = {a["Name"] for a in lam.list_aliases(FunctionName=fn)["Aliases"]}
    assert "own" not in names, f"the refused CreateAlias left an alias: {sorted(names)!r}"

    v2 = _new_version(ctx, fn, "canary")
    made = lam.create_alias(FunctionName=fn, Name="split", FunctionVersion="1",
                            RoutingConfig={"AdditionalVersionWeights": {v2: 0.1}})
    assert made.get("RoutingConfig") == {"AdditionalVersionWeights": {v2: 0.1}}, (
        f"the accepted CreateAlias echoed {made.get('RoutingConfig')!r}")
    alias = lam.get_alias(FunctionName=fn, Name="split")
    assert (alias["FunctionVersion"], alias.get("RoutingConfig")) == (
        "1", {"AdditionalVersionWeights": {v2: 0.1}}), (
        f"the accepted routing reads {alias['FunctionVersion']!r} / {alias.get('RoutingConfig')!r}")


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


def _quiet(fn, *not_found: str) -> None:
    """A teardown step: only the resource's own not-found code means it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _function(ctx, tok: str) -> str:
    """A function whose role carries NO policy (it can write no log group), published as version
    1 with an alias LATEST on it — the stack's shape, one function wide."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=tok), "NoSuchEntity"))
    fn = f"{tok}-fn"

    def create():
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.11", Handler="index.handler",
                                Role=role, Code={"ZipFile": _zip()})
            return True
        except ClientError as exc:
            # A fresh role is not assumable for some seconds; that is the ONE retried refusal.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assumed" in str(exc):
                return False
            raise
    _poll(create, bool, timeout_s=90.0, interval_s=4.0, description=f"role {tok} assumable by Lambda")
    ctx.on_cleanup(lambda: _quiet(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _settled(ctx, fn)
    ver = lam.publish_version(FunctionName=fn)["Version"]
    assert ver == "1", f"the first PublishVersion returned {ver!r}"
    lam.create_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="1")
    return fn


def _settled(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    return _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                 lambda c: c.get("State") == "Active" and c.get("LastUpdateStatus") in (None, "Successful"),
                 timeout_s=120.0, description=f"{fn} Active and settled")


def _new_version(ctx, fn: str, marker: str) -> str:
    """Change the configuration so PublishVersion has something new to publish."""
    lam = ctx.client("lambda")
    lam.update_function_configuration(FunctionName=fn, Description=marker)
    _settled(ctx, fn)
    return lam.publish_version(FunctionName=fn)["Version"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
