"""cfnuf-update-alias-to-a-missing-version-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfnuf-update-alias-to-a-missing-version-rejected"
GROUP = "alias-version"
SERVICES = ["iam", "lambda"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """UpdateAlias to a never-published version is refused with the exact ResourceNotFoundException
    message, moves neither FunctionVersion nor RevisionId, and is refused alike with a stale or a
    current RevisionId; the same call against a real version moves the alias and an invoke through it runs that version.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, ctx.unique_name("sim2real-cfnuf-"))
    expected_msg = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}:593"

    before = lam.get_alias(FunctionName=fn, Name=_ALIAS)
    code, msg = _error(lambda: lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion="593"))
    assert (code, msg) == ("ResourceNotFoundException", expected_msg), (
        f"UpdateAlias to version 593 was answered {code!r}: {msg!r}")
    held = lam.get_alias(FunctionName=fn, Name=_ALIAS)
    assert held["FunctionVersion"] == "1", f"the refused UpdateAlias moved the alias to {held['FunctionVersion']!r}"
    assert held["RevisionId"] == before["RevisionId"], (
        f"the refused UpdateAlias advanced RevisionId from {before['RevisionId']!r} to "
        f"{held['RevisionId']!r}")
    stale_rev = before["RevisionId"]

    v2 = _new_version(ctx, fn, "redeploy")
    assert v2 == "2", f"the second PublishVersion returned {v2!r}"
    moved = lam.update_alias(FunctionName=fn, Name=_ALIAS, FunctionVersion=v2)
    assert moved["RevisionId"] != stale_rev, "RevisionId did not advance after a real UpdateAlias"
    current_rev = moved["RevisionId"]
    out = lam.invoke(FunctionName=fn, Qualifier=_ALIAS)
    assert out.get("ExecutedVersion") == "2", (
        f"after moving the alias, an invoke through it executed {out.get('ExecutedVersion')!r}")

    # The same bad version is rejected identically whether the caller's RevisionId is now stale
    # (it moved to v2 since) or still current: the version check does not wait on the precondition.
    for label, rev in (("stale", stale_rev), ("current", current_rev)):
        code, msg = _error(lambda rev=rev: lam.update_alias(
            FunctionName=fn, Name=_ALIAS, FunctionVersion="593", RevisionId=rev))
        assert (code, msg) == ("ResourceNotFoundException", expected_msg), (
            f"UpdateAlias to version 593 with a {label} RevisionId was answered {code!r}: {msg!r}")
        after = lam.get_alias(FunctionName=fn, Name=_ALIAS)
        assert (after["FunctionVersion"], after["RevisionId"]) == ("2", current_rev), (
            f"the refused UpdateAlias with a {label} RevisionId left "
            f"{(after['FunctionVersion'], after['RevisionId'])!r}")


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


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only `not_found` means gone."""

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
    role = iam.create_role(RoleName=tok, AssumeRolePolicyDocument=_TRUST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=tok), "NoSuchEntity"))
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
