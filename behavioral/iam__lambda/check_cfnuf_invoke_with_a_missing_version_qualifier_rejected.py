"""cfnuf-invoke-with-a-missing-version-qualifier-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-invoke-with-a-missing-version-qualifier-rejected"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


@tags("axis:rejection", "concern:negative-classes", "plane:data", "dp:api", "cap:c1")
def run(ctx) -> None:
    """Invoke and GetFunction qualified with a version that was never published are refused with
    ResourceNotFoundException, while the same calls qualified with the published version succeed
    and report it.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))

    expected = ("ResourceNotFoundException",
                f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:593")
    got = _error(lambda: lam.invoke(FunctionName=fn, Qualifier="593"))
    assert got == expected, f"Invoke Qualifier=593: expected {expected!r}, got {got!r}"
    got = _error(lambda: lam.get_function(FunctionName=fn, Qualifier="593"))
    assert got == expected, f"GetFunction Qualifier=593: expected {expected!r}, got {got!r}"

    out = lam.invoke(FunctionName=fn, Qualifier="1")
    assert out.get("ExecutedVersion") == "1" and "FunctionError" not in out, (
        f"Invoke Qualifier=1 executed {out.get('ExecutedVersion')!r} ({out.get('FunctionError')!r})")
    got = lam.get_function(FunctionName=fn, Qualifier="1")["Configuration"]["Version"]
    assert got == "1", f"GetFunction Qualifier=1 reports version {got!r}"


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
        raise RuntimeError(f"{what}: {exc}") from exc


def _function(ctx, tok: str) -> str:
    """A function whose role carries NO policy (it can write no log group), published as version
    1 with an alias LATEST on it — the stack's shape, one function wide."""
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
    _poll(create, bool, timeout_s=90.0, interval_s=4.0, description=f"role {tok} assumable by Lambda")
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
