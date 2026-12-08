"""update-function-code-without-a-code-location-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-without-a-code-location-rejected"
GROUP = "code-deployment"
SERVICES = ["lambda"]


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until it stays absent for ``reads`` consecutive reads; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _zip(body: str) -> bytes:
    """A deployment package holding one handler module whose source is ``body``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", body)
    return buf.getvalue()


def _handler(word: str) -> bytes:
    """A package whose handler answers ``{"word": word}``."""
    return _zip(f"def handler(event, context):\n    return {{'word': {word!r}}}\n")


def _sha(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _make_role(ctx, iam, *policies: str) -> str:
    """An execution role of this check's own carrying the given AWS managed policies."""
    name = ctx.unique_name("sim2real-fn-role-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for pol in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
        ctx.on_cleanup(_teardown(
            lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_fn(ctx, lam, name: str, role: str, code: dict) -> dict:
    """CreateFunction, retried only while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code=code, Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settle(lam, name)
    return made


def _settle(lam, name: str, qualifier: str | None = None) -> dict:
    """Poll until the function is Active with no update in progress; raise on Failed."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name, **extra)
        assert cfg.get("State") != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        assert cfg.get("LastUpdateStatus") != "Failed", (
            f"update failed: {cfg.get('LastUpdateStatusReason')!r}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert time.monotonic() < deadline, f"function not settled: {cfg.get('State')!r}"
        time.sleep(1)


def _call(lam, name: str, qualifier: str | None = None) -> dict:
    """A synchronous invoke; asserts it ran without a function error and returns its JSON."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=name, Payload=b"{}", **extra)
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier or '$LATEST'} returned {resp['StatusCode']!r}: {body[:300]!r}")
    return json.loads(body)


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "plane:control", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """UpdateFunctionCode naming only the function, with no package location, is refused and the
    deployed code keeps running; the same call with a .zip package then replaces the code.
    """
    lam, iam, logs = ctx.client("lambda"), ctx.client("iam"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-ufc-noloc-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _make_role(ctx, iam, _BASIC)
    first, second = _handler("first"), _handler("second")
    _create_fn(ctx, lam, fn, role, {"ZipFile": first})

    assert _call(lam, fn) == {"word": "first"}, "the deployed package did not answer 'first'"
    before = lam.get_function_configuration(FunctionName=fn)
    assert before["CodeSha256"] == _sha(first), (
        f"CodeSha256 {before['CodeSha256']!r} is not the digest of the uploaded package")

    got = _error(lambda: lam.update_function_code(FunctionName=fn))
    assert got == ("InvalidParameterValueException", "Please provide a source for function code."), (
        f"UpdateFunctionCode without a code location answered {got!r}")

    after = _settle(lam, fn)
    assert after["CodeSha256"] == before["CodeSha256"], (
        f"the refused update changed CodeSha256 to {after['CodeSha256']!r}")
    assert after["RevisionId"] == before["RevisionId"], (
        f"the refused update moved RevisionId from {before['RevisionId']!r} to {after['RevisionId']!r}")
    assert _call(lam, fn) == {"word": "first"}, "the refused update changed what the function runs"

    updated = lam.update_function_code(FunctionName=fn, ZipFile=second)
    assert updated["CodeSha256"] == _sha(second), (
        f"the zip update reported CodeSha256 {updated['CodeSha256']!r}")
    _settle(lam, fn)
    assert _call(lam, fn) == {"word": "second"}, "the zip update did not replace the running code"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
