"""latest-published-qualifier-on-function-without-capacity-provider-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "latest-published-qualifier-on-function-without-capacity-provider-rejected"
GROUP = "qualifiers"
SERVICES = ["lambda"]

_QUALIFIER = "$LATEST.PUBLISHED"
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_SOURCE = """\
import os

def handler(event, context):
    print("RAN " + event["mark"])
    return {"mark": event["mark"], "version": os.environ["AWS_LAMBDA_FUNCTION_VERSION"]}
"""


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the invoke under {_QUALIFIER} was accepted: {result!r}")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-latestpub-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _deploy(ctx, lam, logs, role_arn: str) -> tuple[str, str]:
    """(name, unqualified ARN) of a function with no capacity provider, retrying role propagation."""
    fn = ctx.unique_name("sim2real-latestpub-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=128, Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return fn, created["FunctionArn"]


def _ran(logs, fn: str, marks: set) -> set:
    """The marks among ``marks`` whose RAN line is in the function's log group so far."""
    found: set = set()
    token = None
    while True:
        kwargs = {"logGroupName": f"/aws/lambda/{fn}", "filterPattern": '"RAN "'}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return found
            raise
        for ev in page["events"]:
            found.update(m for m in marks if f"RAN {m}" in ev["message"])
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """On a function with no capacity provider, Qualifier $LATEST.PUBLISHED names nothing:
    Invoke is ResourceNotFoundException before and after a publish, while the version runs.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn, fn_arn = _deploy(ctx, lam, logs, _execution_role(ctx, ctx.client("iam")))
    expected = ("ResourceNotFoundException", f"Function not found: {fn_arn}:{_QUALIFIER}")
    refused = set()

    mark = ctx.unique_name("P0")
    refused.add(mark)
    got = _refusal(lambda: lam.invoke(
        FunctionName=fn, Qualifier=_QUALIFIER, Payload=json.dumps({"mark": mark}).encode()
    ))
    assert got == expected, f"{_QUALIFIER} before any publish gave {got!r}"

    version = lam.publish_version(FunctionName=fn)["Version"]
    assert version == "1", f"the first publish created version {version!r}, expected '1'"

    for invocation_type in ("RequestResponse", "Event"):
        mark = ctx.unique_name("P1")
        refused.add(mark)
        got = _refusal(lambda t=invocation_type, m=mark: lam.invoke(
            FunctionName=fn, Qualifier=_QUALIFIER, InvocationType=t,
            Payload=json.dumps({"mark": m}).encode(),
        ))
        assert got == expected, f"{_QUALIFIER} after publishing gave {got!r} for {invocation_type}"

    # The legal neighbour: the published version itself, by number.
    ok_mark = ctx.unique_name("OK")
    sent = time.monotonic()
    served = lam.invoke(
        FunctionName=fn, Qualifier=version, Payload=json.dumps({"mark": ok_mark}).encode()
    )
    body = json.loads(served["Payload"].read())
    assert served["StatusCode"] == 200 and served.get("ExecutedVersion") == version, (
        f"Qualifier {version} answered {served['StatusCode']!r} with ExecutedVersion "
        f"{served.get('ExecutedVersion')!r}"
    )
    assert body == {"mark": ok_mark, "version": version}, f"version {version} returned {body!r}"

    left = ctx.time_left()
    budget = 150.0 if left is None else max(20.0, min(150.0, left - 90.0))
    while ok_mark not in _ran(logs, fn, {ok_mark}):
        if time.monotonic() - sent > budget:
            raise AssertionError("the served invoke never logged its RAN line")
        time.sleep(1.0)
    latency = time.monotonic() - sent

    # Hold the refused marks absent over a window sized from the served invoke's log latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    leaked: set = set()
    while True:
        leaked |= _ran(logs, fn, refused)
        if time.monotonic() >= window_end:
            break
        time.sleep(2.0)
    assert leaked == set(), f"the handler ran for refused invokes: {sorted(leaked)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
