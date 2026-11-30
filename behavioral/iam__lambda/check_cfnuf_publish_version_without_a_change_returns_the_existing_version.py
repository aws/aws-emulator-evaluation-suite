"""cfnuf-publish-version-without-a-change-returns-the-existing-version."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-publish-version-without-a-change-returns-the-existing-version"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """PublishVersion with nothing changed since version 1 returns version 1 again rather than
    minting 2; after a configuration change it mints 2, ListVersionsByFunction then lists exactly
    $LATEST, 1, 2, and the alias created on version 1 still points at it.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))

    again = lam.publish_version(FunctionName=fn)["Version"]
    assert again == "1", f"PublishVersion with no change returned {again!r}, not the existing '1'"
    v2 = _new_version(ctx, fn, "changed")
    assert v2 == "2", f"PublishVersion after a configuration change returned {v2!r}"
    versions = [v["Version"] for v in lam.list_versions_by_function(FunctionName=fn)["Versions"]]
    assert versions == ["$LATEST", "1", "2"], f"ListVersionsByFunction returned {versions!r}"
    alias = lam.get_alias(FunctionName=fn, Name=_ALIAS)["FunctionVersion"]
    assert alias == "1", (
        f"alias {_ALIAS!r} points at {alias!r} after an unrelated PublishVersion minted {v2!r}; "
        "an alias pins a version until repointed"
    )


_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'success'}\n"
_ALIAS = "LATEST"
_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
    "Action": "sts:AssumeRole"}]})
_TAGS = {"sim2real:managed": "true", "sim2real:check": CHECK}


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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only its own not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _function(ctx, tok: str) -> str:
    """A function whose role carries NO policy (it can write no log group), published as version
    1 with an alias LATEST on it — the stack's shape, one function wide."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=tok), "NoSuchEntity"))
    fn = f"{tok}-fn"

    def create():
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.11", Handler="index.handler",
                                Role=role, Code={"ZipFile": _zip()}, Tags=_TAGS)
            return True
        except ClientError as exc:
            # A fresh role is not assumable for some seconds; that is the ONE retried refusal.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and "assumed" in str(exc):
                return False
            raise
    _poll(create, bool, timeout_s=90.0, interval_s=4.0, description=f"role {tok} assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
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
