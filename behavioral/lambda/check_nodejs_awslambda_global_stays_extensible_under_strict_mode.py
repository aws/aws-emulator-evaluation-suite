"""nodejs-awslambda-global-stays-extensible-under-strict-mode."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nodejs-awslambda-global-stays-extensible-under-strict-mode"
GROUP = "nodejs-runtime"
SERVICES = ["lambda"]

# A strict-mode handler describing the runtime-provided global and adding a property to it;
# in strict mode a write to a frozen or non-extensible object throws instead of being ignored.
_SOURCE = (
    "'use strict';\n"
    "exports.handler = async (event) => {\n"
    "  const g = globalThis.awslambda;\n"
    "  const out = {\n"
    "    kind: typeof g,\n"
    "    extensible: Object.isExtensible(g),\n"
    "    frozen: Object.isFrozen(g),\n"
    "    names: Object.getOwnPropertyNames(g).sort(),\n"
    "    streamify: typeof g.streamifyResponse,\n"
    "    responseStream: typeof g.HttpResponseStream,\n"
    "  };\n"
    "  const marker = { tag: event.tag };\n"
    "  try {\n"
    "    g.InvokeStore = marker;\n"
    "    out.thrown = null;\n"
    "  } catch (err) {\n"
    "    out.thrown = err.name;\n"
    "  }\n"
    "  out.readBack = g.InvokeStore === marker ? g.InvokeStore.tag : null;\n"
    "  return out;\n"
    "};\n"
)
_RUNTIMES = ("nodejs22.x", "nodejs24.x")

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; any error but the named not-found codes propagates."""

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
    """Delete log group ``name`` until ``reads`` reads in a row find it gone."""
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
                raise AssertionError(f"log group {name} still reappearing after {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _SOURCE)
    return buf.getvalue()


def _remove_function(ctx, lam, name: str) -> None:
    """Delete the function, then wait for GetFunction to stop finding it."""
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 900.0) - 30))
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name} was still readable after DeleteFunction")


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-awsglob-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"CreateRole returned {arn!r}"
    return arn


def _deploy(ctx, lam, logs, role: str, runtime: str) -> str:
    name = ctx.unique_name("sim2real-awsglob-fn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime=runtime, Handler="index.handler", Role=role,
                Code={"ZipFile": _package()}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # Lambda refuses a freshly created role until IAM propagation completes.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=name: _remove_function(ctx, lam, n),
                             "ResourceNotFoundException"))
    expected = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    assert made["FunctionArn"] == expected, f"CreateFunction returned ARN {made['FunctionArn']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On nodejs22.x and nodejs24.x the runtime's awslambda global is an extensible, unfrozen object
    carrying streamifyResponse and HttpResponseStream, and a strict-mode handler can add a property.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/config-rs-write-functions.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _role(ctx)

    for runtime in _RUNTIMES:
        fn = _deploy(ctx, lam, logs, role, runtime)
        tag = ctx.unique_name("mark-")
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": tag}).encode())
        out = json.loads(resp["Payload"].read())
        assert (resp["StatusCode"], resp.get("FunctionError")) == (200, None), (
            f"{runtime}: invoke answered {resp['StatusCode']!r}, error "
            f"{resp.get('FunctionError')!r}; payload {out!r}"
        )
        shape = {k: out.get(k) for k in ("kind", "extensible", "frozen", "streamify",
                                          "responseStream")}
        want = {"kind": "object", "extensible": True, "frozen": False, "streamify": "function",
                "responseStream": "function"}
        assert shape == want, f"{runtime}: awslambda global looked like {shape!r}, expected {want!r}"
        names = out.get("names")
        assert isinstance(names, list) and {"streamifyResponse", "HttpResponseStream"} <= set(names), (
            f"{runtime}: awslambda own property names were {names!r}"
        )
        assert (out.get("thrown"), out.get("readBack")) == (None, tag), (
            f"{runtime}: assigning awslambda.InvokeStore threw {out.get('thrown')!r} and read back "
            f"{out.get('readBack')!r}, expected no error and the assigned object"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
