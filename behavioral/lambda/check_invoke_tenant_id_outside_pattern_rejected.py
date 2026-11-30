"""invoke-tenant-id-outside-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-tenant-id-outside-pattern-rejected"
GROUP = "invoke-validation"
SERVICES = ["lambda"]

# The handler stamps its own function with a tag named by the payload, so every run of the
# code leaves a mark the caller can read back through ListTags.
_SOURCE = """
import boto3

def handler(event, context):
    boto3.client("lambda").tag_resource(
        Resource=context.invoked_function_arn, Tags={event["mark"]: "ran"}
    )
    return {"mark": event["mark"], "tenant": getattr(context, "tenant_id", None)}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _drop_role(iam, role: str, policy: str) -> None:
    _ignore_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                    "NoSuchEntity")()
    _ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_function(lam, name: str) -> None:
    """Delete the function and poll until GetFunction no longer finds it."""
    _ignore_missing(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for attempt in range(10):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"function {name} still readable after its delete")


def _clear_log_group(logs, group: str, *, clean_reads: int = 3, budget_s: float = 90.0) -> None:
    """Remove the function's log group until several reads in a row find it gone."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _ignore_missing(lambda: logs.delete_log_group(logGroupName=group),
                            "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} kept reappearing for {budget_s}s")
            time.sleep(3)


def _create_function(lam, name: str, role_arn: str, check: str) -> None:
    """CreateFunction, retried while the freshly made role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role_arn,
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=15, Tags={"sim2real": check},
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the execution role never became assumable by Lambda")


def _marks(lam, arn: str) -> set[str]:
    return set(lam.list_tags(Resource=arn)["Tags"]) - {"sim2real"}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """On a per-tenant function, Invoke refuses a TenantId holding a character outside its
    pattern with the validation message and never runs the code, while a TenantId built from
    every allowed punctuation mark runs it and reaches the handler unchanged.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-tenantpat-")
    role = ctx.unique_name("sim2real-tenantpat-role-")
    policy = "self-tag"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy))
    fn_arn = f"arn:{role_arn.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:function:{name}"
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}],
    }))

    ctx.on_cleanup(lambda g=f"/aws/lambda/{name}": _clear_log_group(logs, g))
    _create_function(lam, name, role_arn, CHECK)
    ctx.on_cleanup(lambda n=name: _drop_function(lam, n))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    arn = lam.get_function(FunctionName=name)["Configuration"]["FunctionArn"]

    # "#" is outside the characters a TenantId may hold.
    bad_tenant = "org#7"
    code, message = _refusal(lambda: lam.invoke(
        FunctionName=name, TenantId=bad_tenant, Payload=json.dumps({"mark": "refused"})))
    expected = (
        f"1 validation error detected: Value '{bad_tenant}' at 'tenantId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9\\._:\\/=+\\-@ ]+"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"TenantId={bad_tenant!r} gave {(code, message)!r}, expected ValidationException {expected!r}"
    )

    # The legal neighbour: every punctuation mark the pattern allows, a space included.
    good_tenant = "org.7_a:b/c=d+e-f@g h"
    started = time.monotonic()
    for attempt in range(8):
        ok = lam.invoke(FunctionName=name, TenantId=good_tenant,
                        Payload=json.dumps({"mark": "control"}))
        body = json.loads(ok["Payload"].read())
        if "FunctionError" not in ok:
            break
        assert "AccessDenied" in json.dumps(body), f"control invoke failed: {body!r}"
        time.sleep(min(2 ** attempt, 15))
    assert ok["StatusCode"] == 200 and "FunctionError" not in ok, (
        f"control invoke with TenantId={good_tenant!r} ended {ok['StatusCode']!r}: {body!r}"
    )
    assert body == {"mark": "control", "tenant": good_tenant}, (
        f"control returned {body!r}, expected the mark and tenant {good_tenant!r}"
    )
    latency = time.monotonic() - started

    seen = _marks(lam, arn)
    assert "control" in seen, f"the control's own tag is missing; tags read {sorted(seen)!r}"

    # Absence held over a window derived from the control's measured latency.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    stray: set[str] = set()
    while True:
        stray |= _marks(lam, arn) & {"refused"}
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert stray == set(), f"code ran for the refused TenantId: marks {sorted(stray)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
