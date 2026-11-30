"""layer-function-update-rejected-for-a-deleted-layer-version."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-function-update-rejected-for-a-deleted-layer-version"
GROUP = "layer-attachment"
SERVICES = ["lambda"]

_HANDLER = '''
import layer_marker


def handler(event, context):
    return {"marker": layer_marker.MARKER}
'''


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunctionConfiguration with a deleted layer version's ARN is refused with
    InvalidParameterValueException and leaves the function's existing layer attached unchanged; the
    positive control is the same function created against the version that still exists.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    archive = _zip({"python/layer_marker.py": "MARKER = 1\n"})
    v1 = lam.publish_layer_version(LayerName=name, Content={"ZipFile": archive}, CompatibleRuntimes=["python3.12"])
    v2 = lam.publish_layer_version(LayerName=name, Content={"ZipFile": archive}, CompatibleRuntimes=["python3.12"])
    fn = _function(ctx, _role(ctx), _HANDLER, [v1["LayerVersionArn"]])

    def attached():
        return [ly["Arn"] for ly in lam.get_function_configuration(FunctionName=fn).get("Layers") or []]

    assert attached() == [v1["LayerVersionArn"]], f"positive control: the function must carry version 1; got {attached()!r}"
    lam.delete_layer_version(LayerName=name, VersionNumber=2)
    code, msg = _error(lambda: lam.update_function_configuration(FunctionName=fn, Layers=[v2["LayerVersionArn"]]))
    assert code == "InvalidParameterValueException", (
        f"attaching a deleted layer version must be refused with InvalidParameterValueException; got {code!r}"
    )
    expected = f"Layer version {v2['LayerVersionArn']} does not exist."
    assert msg == expected, f"expected the exact refusal message {expected!r}, got {msg!r}"
    assert attached() == [v1["LayerVersionArn"]], f"the refused update must leave version 1 attached; got {attached()!r}"


# ===== helpers =====


def _zip(files):
    """A deterministic-enough deflated zip of {name: text}, built in-process (no asset bucket)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn):
    """The (code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS.

    An emulator accepting what real AWS refuses is the strongest signal there is, so success is not
    reported as a sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step: an already-absent resource is done, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"teardown of {what} failed: {exc}") from exc


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish, so a publish that succeeds and a later assertion that fails
    still leave nothing behind. Lists versions afresh at cleanup time: the check may have published
    or deleted versions since.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name


def _role(ctx):
    """A role Lambda may assume, with basic logging, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-lyr-")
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

    def _drop():
        _swallow(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                 f"detach {name}")
        _swallow(lambda: iam.delete_role(RoleName=name), f"role {name}")

    ctx.on_cleanup(_drop)
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    return arn


def _function(ctx, role_arn, source, layers):
    """Create a python3.12 function over *source* with *layers*, wait for Active, return its name.

    The log group is reaped in a LOOP (registered before the create, so LIFO runs it after the
    function delete): a buffered stream can flush after the delete and recreate the group.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")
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
            msg = str(exc)
            if (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in msg and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: _swallow(lambda: lam.delete_function(FunctionName=name),
                                    f"function {name}"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return name


def _reap_log_group(ctx, group):
    """Delete a Lambda log group, then watch for reappearance over a bounded window.

    One delete is one round, not a teardown: a stream buffered by an invocation that already returned
    can flush after the function delete and recreate the group. Two consecutive absent reads end it.
    """
    logs = ctx.client("logs")

    def _present():
        found = logs.describe_log_groups(logGroupNamePrefix=group).get("logGroups") or []
        return any(g["logGroupName"] == group for g in found)

    deadline = time.monotonic() + 45.0
    absent_reads = 0
    while time.monotonic() < deadline:
        _swallow(lambda: logs.delete_log_group(logGroupName=group), f"log group {group}")
        time.sleep(5)
        absent_reads = 0 if _present() else absent_reads + 1
        if absent_reads >= 2:
            return
    raise RuntimeError(f"log group {group} kept reappearing for 45s")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
