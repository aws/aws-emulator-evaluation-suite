"""layer-unchanged-reattach-of-a-deleted-version-still-revalidated."""

from __future__ import annotations

import io
import json
import time
import zipfile
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-unchanged-reattach-of-a-deleted-version-still-revalidated"
GROUP = "layer-attachment"
SERVICES = ["lambda"]

_HANDLER = '''
def handler(event, context):
    import layer_marker
    return {"marker": layer_marker.MARKER}
'''


@tags("axis:rejection", "cap:c3", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A function keeps a deleted layer version only while it references it, and that tolerance is
    not a cache of "already accepted": resubmitting the function's own unchanged Layers value, still
    naming only the now-deleted version, is revalidated and refused like a real change would be.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    token = uuid.uuid4().hex
    archive = _zip({"python/layer_marker.py": f"MARKER = {token!r}\n"})
    v1 = lam.publish_layer_version(LayerName=name, CompatibleRuntimes=["python3.12"],
                                   Content={"ZipFile": archive})["LayerVersionArn"]
    fn = _function(ctx, _role(ctx), _HANDLER, [v1])
    assert _invoke(lam, fn) == ({"marker": token}, None), "positive control: the layer module must import"

    lam.delete_layer_version(LayerName=name, VersionNumber=1)
    assert _layers_of(lam, fn) == [v1], f"the function must still hold the deleted version; got {_layers_of(lam, fn)!r}"

    got = _error(lambda: lam.update_function_configuration(FunctionName=fn, Layers=[v1]))
    want = ("InvalidParameterValueException", f"Layer version {v1} does not exist.")
    assert got == want, (
        f"resubmitting the function's own unchanged (now-deleted) layer list: expected {want!r}, got {got!r}"
    )
    assert _layers_of(lam, fn) == [v1], (
        f"the refused no-op update must leave the stale reference exactly as it was; got {_layers_of(lam, fn)!r}"
    )
    assert _invoke(lam, fn) == ({"marker": token}, None), (
        "the refused no-op update must not disturb the module the stale reference still backs"
    )


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _layer_name(ctx):
    """A unique layer name whose every listed version is deleted at cleanup."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrreatt-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                lam.delete_layer_version(LayerName=name, VersionNumber=lv["Version"])

    ctx.on_cleanup(_drop)
    return name


def _role(ctx):
    """A role Lambda may assume, with basic logging, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lyrreatt-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _function(ctx, role_arn, source, layers):
    """Create a python3.12 function over source with layers, wait for Active, return its name."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrreatt-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 120.0
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip({"app.py": source})}, Layers=layers, Timeout=30,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A fresh role is not assumable at once; this specific refusal is retried, nothing else.
            if (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in str(exc) and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _layers_of(lam, fn):
    """The layer version ARNs GetFunctionConfiguration reports for fn."""
    return [ly["Arn"] for ly in lam.get_function_configuration(FunctionName=fn).get("Layers") or []]


def _invoke(lam, fn):
    """(payload, FunctionError) of a synchronous invoke."""
    resp = lam.invoke(FunctionName=fn)
    return json.loads(resp["Payload"].read()), resp.get("FunctionError")


def _reap_log_group(ctx, group, budget_s: float = 60.0):
    """Delete the function's log group until two consecutive reads find it absent; raises on deadline."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups") or []
        if any(g["logGroupName"] == group for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
            if absent >= 2:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {group} still present after {budget_s}s of deletes")
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
