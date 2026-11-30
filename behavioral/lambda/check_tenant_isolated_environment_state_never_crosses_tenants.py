"""tenant-isolated-environment-state-never-crosses-tenants."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-environment-state-never-crosses-tenants"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

# Each environment mints one id at init and drops a marker per tenant it served into /tmp.
_SOURCE = """\
import os
import uuid

ENV_ID = uuid.uuid4().hex
SERVED = []


def handler(event, context):
    left = sorted(n[len("served-"):] for n in os.listdir("/tmp") if n.startswith("served-"))
    before = list(SERVED)
    SERVED.append(context.tenant_id)
    with open("/tmp/served-" + context.tenant_id, "w") as fh:
        fh.write("x")
    return {"env": ENV_ID, "tenant": context.tenant_id, "tmp": left, "memory": before}
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _package(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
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


def _window(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tenv-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, role: str) -> str:
    """A PER_TENANT function, retrying only while the new role is not yet assumable."""
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-tenv-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role, Runtime="python3.13", Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=10, MemorySize=128,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _window(ctx, 180.0)
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return name
        assert state == "Pending", f"function reached state {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {state!r} when its wait ran out")
        time.sleep(2)


def _call(lam, fn: str, tenant: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}", TenantId=tenant)
    body = json.loads(resp["Payload"].read())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke for tenant {tenant!r} returned {resp['StatusCode']!r} with {body!r}"
    )
    return body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a PER_TENANT function, an execution environment serves one tenant only: no invoke sees
    another tenant's /tmp file or in-memory state, no environment id answers two tenants, and a
    warm environment serving the same tenant again still holds that tenant's own state.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, _exec_role(ctx))

    tenants = ["sim2real-north", "sim2real-south"]
    order = [tenants[0], tenants[0], tenants[1], tenants[1], tenants[0], tenants[1]]
    envs: dict[str, set] = {t: set() for t in tenants}
    reused = {t: 0 for t in tenants}
    for tenant in order:
        body = _call(lam, fn, tenant)
        assert body["tenant"] == tenant, (
            f"handler saw tenant {body['tenant']!r} for an invoke sent as {tenant!r}"
        )
        assert isinstance(body["env"], str) and re.fullmatch(r"[0-9a-f]{32}", body["env"]), (
            f"environment id is not 32 lowercase hex digits: {body['env']!r}"
        )
        assert set(body["tmp"]) <= {tenant}, (
            f"an environment serving {tenant!r} held /tmp markers of {body['tmp']!r}"
        )
        assert set(body["memory"]) <= {tenant}, (
            f"an environment serving {tenant!r} had already served {body['memory']!r} in memory"
        )
        if body["env"] in envs[tenant]:
            # A warm environment of the same tenant keeps the state its earlier invoke left.
            assert body["tmp"] == [tenant] and body["memory"] and set(body["memory"]) == {tenant}, (
                f"a reused environment of {tenant!r} lost its state: tmp {body['tmp']!r}, "
                f"memory {body['memory']!r}"
            )
            reused[tenant] += 1
        envs[tenant].add(body["env"])

    shared = envs[tenants[0]] & envs[tenants[1]]
    assert not shared, f"{len(shared)} execution environment(s) answered both tenants"
    assert all(reused[t] for t in tenants), (
        f"no tenant environment served a repeat invoke; reuses per tenant: {reused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
