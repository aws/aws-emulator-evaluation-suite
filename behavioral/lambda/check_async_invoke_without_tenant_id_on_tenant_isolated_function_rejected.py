"""async-invoke-without-tenant-id-on-tenant-isolated-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "async-invoke-without-tenant-id-on-tenant-isolated-function-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_TRUST_DOC = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOG_WRITE = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_TAG_SELF = "self-tag"

# Each run records its mark twice: a log line, and a tag on the function read back through Lambda.
_WORKER = (
    "import time\n"
    "import boto3\n"
    "from botocore.exceptions import ClientError\n"
    "_LAMBDA = boto3.client('lambda')\n"
    "def handler(event, context):\n"
    "    print('handled ' + event['mark'] + ' for ' + str(context.tenant_id))\n"
    "    for attempt in range(8):\n"
    "        try:\n"
    "            _LAMBDA.tag_resource(Resource=context.invoked_function_arn,\n"
    "                                 Tags={event['mark']: str(context.tenant_id)})\n"
    "            return None\n"
    "        except ClientError as exc:\n"
    "            if exc.response['Error']['Code'] != 'AccessDeniedException' or attempt == 7:\n"
    "                raise\n"
    "            time.sleep(3)\n"
)


def _zipped() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("worker.py", _WORKER)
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
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _drop_role(iam, role: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=_TAG_SELF),
                 lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_LOG_WRITE)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    iam.delete_role(RoleName=role)


def _lines(logs, group: str, mark: str) -> list[str]:
    """Log lines in ``group`` naming ``mark``; none while the group does not exist yet."""
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern=f'"{mark}"')["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"].strip() for e in events]


def _tagged(lam, arn: str, mark: str) -> list[str]:
    """The tag the handler wrote for ``mark``, as one ``mark=tenant`` entry, or nothing."""
    tags_now = lam.list_tags(Resource=arn)["Tags"]
    return [f"{mark}={tags_now[mark]}"] if mark in tags_now else []


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _latency(observe, budget_s: float, cap_s: float) -> tuple[float, list]:
    start = time.monotonic()
    while True:
        seen = observe()
        if seen:
            return time.monotonic() - start, seen
        if time.monotonic() - start > budget_s:
            if budget_s < cap_s:
                raise TimeoutError(
                    "the accepted async event left no trace: the run budget ended first; not graded"
                )
            raise AssertionError(f"the accepted async event left no trace in {budget_s:.0f}s")
        time.sleep(2)


def _absent_for(observe, latency_s: float) -> list:
    window = max(10.0, 3.0 * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An Event invoke of a PER_TENANT function with no TenantId is refused at the API and never
    runs, while an Event invoke carrying a TenantId is queued and runs for that tenant.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam, iam, logs = ctx.client("lambda"), ctx.client("iam"), ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-tasync-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_TRUST_DOC,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_LOG_WRITE)

    fn = ctx.unique_name("sim2real-behav-tasync-")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName=_TAG_SELF, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "lambda:TagResource",
            "Resource": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}",
        }],
    }))
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="worker.handler", Role=role_arn,
                Code={"ZipFile": _zipped()}, TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            # IAM propagation: a just-created role is briefly not assumable by Lambda.
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    active_s = _budget_s(ctx, 120.0, 120)
    deadline = time.monotonic() + active_s
    while (state := lam.get_function_configuration(FunctionName=fn).get("State")) != "Active":
        if state == "Failed" or time.monotonic() > deadline:
            if state != "Failed" and active_s < 120.0:
                raise TimeoutError(
                    f"function stopped at State {state!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"function stopped at State {state!r}")
        time.sleep(2)

    tenant = f"{fn}-west"
    good_mark, bad_mark = ctx.unique_name("queued-"), ctx.unique_name("untenanted-")
    queued = lam.invoke(FunctionName=fn, InvocationType="Event", TenantId=tenant,
                        Payload=json.dumps({"mark": good_mark}).encode())
    assert queued["StatusCode"] == 202, f"the tenant's Event invoke answered {queued['StatusCode']!r}"

    try:
        stray = lam.invoke(FunctionName=fn, InvocationType="Event",
                           Payload=json.dumps({"mark": bad_mark}).encode())
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the untenanted Event invoke was accepted: {stray['StatusCode']!r}")
    assert refusal == (
        "InvalidParameterValueException",
        "The invoked function is enabled with tenancy configuration. "
        "Add a valid tenant ID in your request and try again.",
    ), f"the untenanted Event invoke was refused with {refusal!r}"

    latency, ran = _latency(lambda: _lines(logs, group, good_mark),
                            _budget_s(ctx, 180.0, 150), 180.0)
    # Async delivery is at least once, so a duplicate line is allowed; its content is not.
    assert set(ran) == {f"handled {good_mark} for {tenant}"}, f"the tenant's event logged {ran!r}"
    tag_latency, marked = _latency(lambda: _tagged(lam, fn_arn, good_mark),
                                   _budget_s(ctx, 60.0, 150), 60.0)
    assert marked == [f"{good_mark}={tenant}"], f"the tenant's event tagged the function {marked!r}"
    leaked = _absent_for(
        lambda: _lines(logs, group, bad_mark) + _tagged(lam, fn_arn, bad_mark),
        max(latency, tag_latency),
    )
    assert leaked == [], f"the refused event ran anyway, logging or tagging {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
