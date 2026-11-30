"""update-function-code-source-kms-key-arn-over-10000-characters-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-source-kms-key-arn-over-10000-characters-rejected"
GROUP = "packaging"
SERVICES = ["lambda"]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _bundle(answer: str) -> bytes:
    """A zip whose handler returns ``answer``."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.py", f"def handler(event, context):\n    return {answer!r}\n")
    return out.getvalue()


def _sha256_b64(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure other than the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
    """Re-delete ``name`` until it stays absent for ``reads`` reads; raise past the budget."""
    deadline = time.monotonic() + budget_s
    streak = 0
    while streak < reads:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            streak = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            streak += 1
        if streak < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} did not stay deleted within {budget_s}s")
            time.sleep(interval_s)


def _rejection(fn):
    """(code, message) of the ClientError from ``fn``; a success raises with what came back."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {value!r}")


def _invoke(lam, name: str):
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    payload = out["Payload"].read()
    assert out.get("FunctionError") is None, f"the invocation failed: {payload!r}"
    return json.loads(payload)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode refuses a SourceKMSKeyArn over 10000 characters and the function keeps
    serving its old code; the same update with an empty SourceKMSKeyArn deploys the new code.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-fn-")
    role = ctx.unique_name("sim2real-behav-role-")
    first, second = _bundle("first-build"), _bundle("second-build")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    wait_s = 2.0
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": first}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Message"] != _ROLE_PENDING:
                raise
            time.sleep(wait_s)  # IAM propagation of the new role
            wait_s = min(wait_s * 2, 20.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _invoke(lam, fn) == "first-build", "the first build did not serve"

    partition = created["FunctionArn"].split(":")[1]
    stem = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/"
    over = stem + "k" * (10001 - len(stem))
    assert len(over) == 10001, f"the over-limit ARN is {len(over)} characters"

    got = _rejection(lambda: lam.update_function_code(
        FunctionName=fn, ZipFile=second, SourceKMSKeyArn=over))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'sourceKMSKeyArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 10000",
    ), f"a 10001-character SourceKMSKeyArn drew {(got[0], got[1][:200])!r}"

    kept = lam.get_function(FunctionName=fn)["Configuration"]["CodeSha256"]
    assert kept == _sha256_b64(first), "the refused update changed the deployed package hash"
    assert _invoke(lam, fn) == "first-build", "after the refusal the function no longer serves"

    # Legal neighbour: the empty string sits at the member's lower bound.
    updated = lam.update_function_code(FunctionName=fn, ZipFile=second, SourceKMSKeyArn="")
    assert updated["CodeSha256"] == _sha256_b64(second), (
        f"the accepted update reports hash {updated['CodeSha256']!r}"
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _invoke(lam, fn) == "second-build", "the accepted update did not serve its new code"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
