"""create-function-malformed-layer-arn-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-function-malformed-layer-arn-rejected'
GROUP = 'layers'
SERVICES = ['lambda']

RUNTIME = "python3.12"
BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

HANDLER = """
def handler(event, context):
    import layer_marker
    return {"token": layer_marker.TOKEN, "file": layer_marker.__file__}
"""


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 3.0,
                    budget_s: float = 30.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-lyrrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=BASIC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=BASIC_POLICY),
                             "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> dict:
    """CreateFunction, retried while a just-created role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidParameterValueException"
                           and "cannot be assumed" in err.get("Message", ""))
            if not propagating or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)
    raise AssertionError("unreachable")


def _delete_function(lam, name: str) -> None:
    lam.delete_function(FunctionName=name)
    for _ in range(20):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1.5)
    raise AssertionError(f"function {name} still readable after delete")


def _own_function_names(lam, name: str) -> list:
    pages = lam.get_paginator("list_functions").paginate()
    return [f["FunctionName"] for page in pages for f in page["Functions"]
            if f["FunctionName"] == name]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateFunction refuses a Layers entry that is not a versioned layer ARN and creates nothing,
    while the same call naming a real layer version mounts its content under /opt at invoke.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role_arn = _execution_role(ctx, iam)

    layer_name = ctx.unique_name("sim2real-behav-lyr-")
    token = uuid.uuid4().hex
    layer = lam.publish_layer_version(
        LayerName=layer_name,
        Description="sim2real layer for a Layers validation check",
        Content={"ZipFile": _zip({"python/layer_marker.py": f"TOKEN = {token!r}\n"})},
        CompatibleRuntimes=[RUNTIME],
    )
    layer_arn = layer["LayerVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda v=layer["Version"]: lam.delete_layer_version(LayerName=layer_name, VersionNumber=v),
        "ResourceNotFoundException"))
    assert layer_arn.startswith(f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{layer_name}:"), (
        f"layer version ARN has an unexpected shape: {layer_arn!r}"
    )

    fn = ctx.unique_name("sim2real-behav-lyrfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    code = {"ZipFile": _zip({"app.py": HANDLER})}
    common = dict(FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="app.handler",
                  Code=code, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})

    # An ARN naming a layer but no version number does not match the layer version ARN pattern.
    unversioned = f"arn:aws:lambda:{ctx.region}:111122223333:layer:shared-utils"
    try:
        got = _refusal(lambda: lam.create_function(Layers=[unversioned], **common))
    finally:
        ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn), "ResourceNotFoundException"))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '[{unversioned}]' at 'layers' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or equal "
        "to 2048, Member must have length greater than or equal to 1, Member must satisfy regular "
        "expression pattern: ((arn:(aws[a-zA-Z-]*)?:lambda:(eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?"
        "-[a-z]+-\\d{1}:\\d{12}:layer:[a-zA-Z0-9-_]+:[0-9]+)|(arn:[a-zA-Z0-9-]+:lambda:::awslayer:"
        "[a-zA-Z0-9-_]+)), Member must not be null]",
    )
    assert got == expected, f"an unversioned layer ARN was answered {got!r}, expected {expected!r}"
    assert _own_function_names(lam, fn) == [], "the refused CreateFunction still created the function"

    created = _create_function(lam, Layers=[layer_arn], **common)
    assert [entry["Arn"] for entry in created.get("Layers", [])] == [layer_arn], (
        f"the created function lists layers {created.get('Layers')!r}, expected only the one sent"
    )
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    config = lam.get_function_configuration(FunctionName=fn)
    layers = config.get("Layers", [])
    assert [(entry["Arn"], entry["CodeSize"]) for entry in layers] == [
        (layer_arn, layer["Content"]["CodeSize"])
    ], f"the function's configuration lists layers {layers!r}"

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the handler failed: {body!r}"
    assert body == {"token": token, "file": "/opt/python/layer_marker.py"}, (
        f"the handler read {body!r} from the layer, expected the published token under /opt/python"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
