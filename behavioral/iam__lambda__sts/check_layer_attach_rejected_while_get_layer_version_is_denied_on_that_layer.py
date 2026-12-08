"""layer-attach-rejected-while-get-layer-version-is-denied-on-that-layer."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-attach-rejected-while-get-layer-version-is-denied-on-that-layer"
GROUP = "layer-permissions"
SERVICES = ["iam", "lambda", "sts"]

_RUNTIME = "python3.13"
_SESSION = "layer-attacher"

# The function reports which marker files the attached layers placed under /opt.
_HANDLER = """\
import glob


def handler(event, context):
    found = []
    for path in sorted(glob.glob("/opt/layer-mark-*.txt")):
        with open(path) as fh:
            found.append(fh.read())
    return found
"""


def _archive(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _publish(lam, ctx, label: str):
    """Publish a one-version layer carrying a single marker file; it is deleted at cleanup."""
    name = ctx.unique_name(f"sim2real-xsvc-ly{label}-")
    out = lam.publish_layer_version(
        LayerName=name,
        Content={"ZipFile": _archive({f"layer-mark-{label}.txt": label})},
        CompatibleRuntimes=[_RUNTIME],
        Description="sim2real layer for a permission check",
    )
    version = out["Version"]
    ctx.on_cleanup(lambda n=name, v=version: lam.delete_layer_version(LayerName=n, VersionNumber=v))
    return name, out["LayerVersionArn"]


def _execution_role(iam, ctx) -> str:
    """A role Lambda may assume that grants nothing, so the function writes no log group."""
    name = ctx.unique_name("sim2real-xsvc-exec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(lam, ctx, role_arn: str):
    name = ctx.unique_name("sim2real-xsvc-fn-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _archive({"index.py": _HANDLER})}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _attacher_policy(region: str, account: str, fn_arn: str, layers: list, denied: list) -> str:
    def layer_arn(n: str) -> str:
        return f"arn:aws:lambda:{region}:{account}:layer:{n}:*"

    statements = [
        {"Effect": "Allow",
         "Action": ["lambda:GetFunctionConfiguration", "lambda:UpdateFunctionConfiguration"],
         "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:GetLayerVersion",
         "Resource": [layer_arn(n) for n in layers]},
    ]
    if denied:
        statements.append({"Effect": "Deny", "Action": "lambda:GetLayerVersion",
                           "Resource": [layer_arn(n) for n in denied]})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _attacher(ctx, iam, sts, policy: str):
    """A role this account may assume, carrying ``policy`` inline; returns (lambda client, ARN)."""
    name = ctx.unique_name("sim2real-xsvc-att-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="attach-layers", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="attach-layers"), "NoSuchEntity"))
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{name}",
                                    RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            # A new trust policy is refused until it propagates.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    caller = ctx.client("sts", creds=keys).get_caller_identity()["Arn"]
    return ctx.client("lambda", creds=keys), caller


def _with_propagation(fn):
    """Run ``fn`` until a role's fresh grant stops being refused (ten tries at most)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _settled_layers(lam, fn: str) -> list:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    cfg = lam.get_function_configuration(FunctionName=fn)
    assert cfg["LastUpdateStatus"] == "Successful", f"the update ended {cfg['LastUpdateStatus']!r}"
    return [layer["Arn"] for layer in cfg.get("Layers", [])]


def _markers(lam, fn: str) -> list:
    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = out["Payload"].read()
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"the invocation failed: status {out['StatusCode']!r}, body {body[:300]!r}")
    return json.loads(body)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A caller denied lambda:GetLayerVersion on one layer cannot attach it to a function while a
    layer it may read still attaches; a twin caller without the deny adds both in the same update.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/debugging.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/adding-layers.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/permissions-user-layer.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    readable, readable_arn = _publish(lam, ctx, "alpha")
    blocked, blocked_arn = _publish(lam, ctx, "beta")
    fn, fn_arn = _function(lam, ctx, _execution_role(iam, ctx))
    both = [readable, blocked]
    caller_lam, caller = _attacher(
        ctx, iam, sts, _attacher_policy(ctx.region, ctx.account, fn_arn, both, [blocked]))
    twin_lam, _ = _attacher(ctx, iam, sts, _attacher_policy(ctx.region, ctx.account, fn_arn, both, []))

    # Positive control: the readable layer attaches through the same caller.
    _with_propagation(lambda: caller_lam.update_function_configuration(
        FunctionName=fn, Layers=[readable_arn]))
    assert _settled_layers(lam, fn) == [readable_arn], "the readable layer was not attached"
    assert _markers(lam, fn) == ["alpha"], "the attached layer's file is not under /opt"

    got = _refusal(lambda: caller_lam.update_function_configuration(
        FunctionName=fn, Layers=[readable_arn, blocked_arn]))
    want = ("AccessDeniedException",
            f"User: {caller} is not authorized to perform: lambda:GetLayerVersion on resource: "
            f"{blocked_arn} with an explicit deny in an identity-based policy")
    assert got == want, f"attaching the denied layer answered {got!r}, expected {want!r}"

    layers = _settled_layers(lam, fn)
    assert layers == [readable_arn], f"the refused update changed the layers to {layers!r}"
    found = _markers(lam, fn)
    assert found == ["alpha"], f"after the refusal the function sees layer files {found!r}"

    # A twin caller whose policy differs only by the missing deny sends the identical update.
    _with_propagation(lambda: twin_lam.update_function_configuration(
        FunctionName=fn, Layers=[readable_arn, blocked_arn]))
    layers = _settled_layers(lam, fn)
    assert layers == [readable_arn, blocked_arn], f"after the deny was lifted layers are {layers!r}"
    found = _markers(lam, fn)
    assert found == ["alpha", "beta"], f"with both layers the function sees {found!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
