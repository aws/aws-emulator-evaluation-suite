"""update-function-code-without-code-location-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-without-code-location-rejected"
GROUP = "code-deployment"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_EXPECTED_MESSAGE = "Please provide a source for function code."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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


def _package(marker: str) -> bytes:
    """A zip whose handler returns ``marker``, so an invoke tells the two packages apart."""
    src = f"def handler(event, context):\n    return {{'build': {marker!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", src)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settled(lam, name: str) -> dict:
    """The configuration once the function is Active and its last update has finished."""
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert cfg.get("State") != "Failed" and cfg.get("LastUpdateStatus") != "Failed", (
            f"function failed: {cfg.get('StateReason') or cfg.get('LastUpdateStatusReason')!r}"
        )
        assert time.monotonic() < deadline, (
            f"function still {cfg.get('State')!r}/{cfg.get('LastUpdateStatus')!r} after 120 s"
        )
        time.sleep(2)


def _invoke_build(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke returned {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:200]!r}"
    )
    return json.loads(body)["build"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """UpdateFunctionCode naming only the function, with no zip, S3 location or image, is refused
    and the deployed code keeps running; the same call carrying a zip deploys that zip.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-ufc-noloc-")
    role_name = ctx.unique_name("sim2real-ufc-noloc-role-")

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    first, second = _package("first"), _package("second")
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": first}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    before = _settled(lam, fn)
    assert before["CodeSha256"] == _sha256_b64(first), (
        f"CodeSha256 {before['CodeSha256']!r} is not the sha256 of the uploaded zip"
    )
    assert _invoke_build(lam, fn) == "first", "the first package did not answer the first invoke"

    got = _error(lambda: lam.update_function_code(FunctionName=fn))
    assert got == ("InvalidParameterValueException", _EXPECTED_MESSAGE), (
        f"UpdateFunctionCode with no code location answered {got!r}"
    )

    after_refusal = lam.get_function(FunctionName=fn)["Configuration"]
    assert after_refusal["CodeSha256"] == before["CodeSha256"], (
        f"the refused update changed CodeSha256 to {after_refusal['CodeSha256']!r}"
    )
    assert after_refusal["RevisionId"] == before["RevisionId"], (
        "the refused update advanced the function's RevisionId"
    )
    assert _invoke_build(lam, fn) == "first", "the refused update changed the running code"

    lam.update_function_code(FunctionName=fn, ZipFile=second)
    deployed = _settled(lam, fn)
    assert deployed["CodeSha256"] == _sha256_b64(second), (
        f"after the zip update CodeSha256 is {deployed['CodeSha256']!r}, not the new zip's sha256"
    )
    build = _invoke_build(lam, fn)
    assert build == "second", f"after the zip update the function answered {build!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
