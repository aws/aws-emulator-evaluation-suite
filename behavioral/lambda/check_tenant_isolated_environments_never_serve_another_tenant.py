"""tenant-isolated-environments-never-serve-another-tenant."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-environments-never-serve-another-tenant"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

# Each environment keeps the tenants it has served both on local disk and in process memory, and
# reports what it held before the current invocation.
_SOURCE = """\
import os

_SERVED = []
_LEDGER = "/tmp/served-tenants"


def handler(event, context):
    on_disk = []
    if os.path.exists(_LEDGER):
        with open(_LEDGER) as ledger:
            on_disk = ledger.read().split()
    in_memory = list(_SERVED)
    with open(_LEDGER, "a") as ledger:
        ledger.write(context.tenant_id + "\\n")
    _SERVED.append(context.tenant_id)
    return {"tenant": context.tenant_id, "disk": on_disk, "memory": in_memory,
            "request": event["request"]}
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_TENANTS = ("tenant-north", "tenant-south")


def _code_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tienv-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _isolated_function(ctx, lam, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-tienv-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role_arn, Runtime="python3.13", Handler="app.handler",
                Code={"ZipFile": _code_zip()}, Timeout=5, MemorySize=128,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Alternating invokes of a per-tenant isolated function by two tenants never land in an
    environment that served the other tenant: neither /tmp nor process memory holds its id.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    fn = _isolated_function(ctx, lam, _execution_role(ctx))

    replies = []
    for request in range(6):
        tenant = _TENANTS[request % 2]
        resp = lam.invoke(
            FunctionName=fn, TenantId=tenant, Payload=json.dumps({"request": request})
        )
        body = json.loads(resp["Payload"].read())
        assert resp["StatusCode"] == 200 and resp.get("FunctionError") is None, (
            f"invoke {request} as {tenant} failed: status={resp['StatusCode']!r} body={body!r}"
        )
        assert body["tenant"] == tenant and body["request"] == request, (
            f"invoke {request} sent as {tenant} ran as {body['tenant']!r} for {body['request']!r}"
        )
        replies.append(body)

    for body in replies:
        foreign = {t for t in body["disk"] + body["memory"] if t != body["tenant"]}
        assert not foreign, (
            f"request {body['request']} for {body['tenant']} ran in an environment that had "
            f"served {sorted(foreign)!r}: disk={body['disk']!r} memory={body['memory']!r}"
        )
        assert body["disk"] == body["memory"], (
            f"request {body['request']}: the environment's /tmp ledger {body['disk']!r} "
            f"disagrees with its process memory {body['memory']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
