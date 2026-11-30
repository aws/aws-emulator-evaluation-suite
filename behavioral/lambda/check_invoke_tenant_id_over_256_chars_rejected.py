"""invoke-tenant-id-over-256-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-tenant-id-over-256-chars-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = """\
def main(event, context):
    seen = context.tenant_id
    return {"length": len(seen), "seen": seen, "label": event["label"]}
"""

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)

# Every character class the TenantId pattern admits, so the boundary value is not a plain run.
_ALPHABET = "Ab9._:/=+-@ z"


def _tenant(length: int) -> str:
    text = (_ALPHABET * (length // len(_ALPHABET) + 1))[:length - 1]
    return text + "Q"


def _bundle() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("tenant_probe.py", _SOURCE)
    return data.getvalue()


def _undo(fn, *missing: str):
    """A teardown that re-raises every error except the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _purge_logs(logs, group: str, budget_s: float = 60.0) -> None:
    """Delete ``group`` until it stays absent over three reads; raise if it keeps coming back."""
    limit = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(entry["logGroupName"] == group for entry in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > limit:
                raise AssertionError(f"{group!r} was still being recreated after {budget_s}s")
            time.sleep(2.0)


def _refused(call) -> tuple:
    """``(code, message)`` of the refusal; an accepted call fails the check with what it returned."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _isolated_function(ctx, lam) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-tid-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-tid-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _purge_logs(logs, f"/aws/lambda/{name}"))
    # IAM propagation: a fresh role is briefly reported as not assumable by Lambda.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role_arn, Runtime="python3.13",
                Handler="tenant_probe.main", Code={"ZipFile": _bundle()},
                Timeout=15, MemorySize=128,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if attempt == 9 or "cannot be assumed" not in exc.response["Error"].get("Message", ""):
                raise
            time.sleep(min(1.5 * 2 ** attempt, 12.0))
    ctx.on_cleanup(
        _undo(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _call(lam, fn: str, tenant: str, label: str) -> dict:
    out = lam.invoke(
        FunctionName=fn, TenantId=tenant, Payload=json.dumps({"label": label}).encode()
    )
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and out.get("FunctionError") is None, (
        f"invoke with a {len(tenant)}-character TenantId answered {out['StatusCode']!r}: {body!r}"
    )
    return body


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A tenant-isolated function's TenantId is held to 1..256 characters: a 1- and a 256-character
    id reach the handler intact, while a 257-character id is refused before the function runs.
    """
    lam = ctx.client("lambda")
    fn = _isolated_function(ctx, lam)

    longest = _tenant(256)
    shortest = "k"
    assert _call(lam, fn, longest, "max") == {"length": 256, "seen": longest, "label": "max"}, (
        "the handler did not see the 256-character TenantId it was invoked with"
    )
    one = _call(lam, fn, shortest, "min")
    assert one == {"length": 1, "seen": shortest, "label": "min"}, (
        f"the handler reported {one!r} for the 1-character TenantId"
    )

    over = _tenant(257)
    code, message = _refused(
        lambda: lam.invoke(FunctionName=fn, TenantId=over, Payload=b'{"label": "over"}')
    )
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'tenantId' failed to satisfy "
        "constraint: Member must have length less than or equal to 256",
    ), f"a 257-character TenantId was refused with {code!r}: {message!r}"

    again = _call(lam, fn, longest, "after")
    assert again == {"length": 256, "seen": longest, "label": "after"}, (
        f"after the refusal the 256-character tenant was served {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
