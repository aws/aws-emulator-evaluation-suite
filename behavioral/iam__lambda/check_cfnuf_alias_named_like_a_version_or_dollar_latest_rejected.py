"""cfnuf-alias-named-like-a-version-or-dollar-latest-rejected."""

from __future__ import annotations

import io
import json
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-alias-named-like-a-version-or-dollar-latest-rejected"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


def _budget_s(ctx, cap_s):
    """A poll's timeout, bounded by the runner's remaining time so the poll fails with its own message."""
    left = ctx.time_left()
    return max(1.0, min(cap_s, (cap_s if left is None else left) - 5.0))


@tags("axis:rejection", "concern:negative-classes", "plane:control", "plane:data", "dp:api", "cap:c1")
def run(ctx) -> None:
    """An all-digit alias name or "$LATEST" is refused with ValidationException, while "LATEST" is
    an ordinary alias: invoking through it executes version 1, and "$LATEST" executes $LATEST.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))

    for bad in ("593", "$LATEST"):
        err = _error(lambda b=bad: lam.create_alias(FunctionName=fn, Name=b, FunctionVersion="1"))
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{bad}' at 'name' failed to satisfy constraint: "
            "Member must satisfy regular expression pattern: (?!^[0-9]+$)([a-zA-Z0-9-_]+)",
        )
        assert err == expected, f"CreateAlias named {bad!r}: expected {expected!r}, got {err!r}"
    names = sorted(a["Name"] for a in lam.list_aliases(FunctionName=fn)["Aliases"])
    assert names == [_ALIAS], f"refused names left aliases {names!r}"

    via_alias = lam.invoke(FunctionName=fn, Qualifier=_ALIAS).get("ExecutedVersion")
    via_latest = lam.invoke(FunctionName=fn, Qualifier="$LATEST").get("ExecutedVersion")
    assert (via_alias, via_latest) == ("1", "$LATEST"), (
        f"Qualifier=LATEST executed {via_alias!r} and Qualifier=$LATEST executed {via_latest!r}")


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
    """A teardown step: NotFound is success, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        if "NotFound" not in exc.response["Error"]["Code"] and "NoSuchEntity" not in exc.response["Error"]["Code"]:
            raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _function(ctx, tok: str) -> str:
    """A function whose role carries no policy (it can write no log group), published as version 1
    with an alias named LATEST on it."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _quiet(lambda: iam.delete_role(RoleName=tok), f"role {tok}"))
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
    _poll(create, bool, timeout_s=_budget_s(ctx, 90.0), interval_s=4.0,
          description=f"role {tok} assumable by Lambda")
    ctx.on_cleanup(lambda: _quiet(lambda: lam.delete_function(FunctionName=fn), f"function {fn}"))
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
