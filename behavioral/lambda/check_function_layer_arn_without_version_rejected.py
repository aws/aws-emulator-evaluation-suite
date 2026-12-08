"""function-layer-arn-without-version-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-layer-arn-without-version-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

_HANDLER = """
def handler(event, context):
    try:
        import layer_marker
    except ImportError:
        return {"marker": None}
    return {"marker": layer_marker.VALUE}
"""


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in files.items():
            zf.writestr(path, text)
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an acceptance raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raises after
    ``budget_s``, since a late buffered flush can recreate the group."""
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


def _marker(lam, fn: str):
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoking {fn} answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:300]!r}"
    )
    return json.loads(body)["marker"]


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retrying only while IAM has not yet let Lambda assume the new role."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A function's Layers takes a layer version ARN: the layer's unversioned ARN is refused and
    leaves the function without it, while the versioned ARN attaches the code the function imports.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/adding-layers.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    token = ctx.unique_name("marker-")

    layer = ctx.unique_name("sim2real-layerarn-")
    published = lam.publish_layer_version(
        LayerName=layer, CompatibleRuntimes=["python3.13"],
        Content={"ZipFile": _zip({"python/layer_marker.py": f"VALUE = {token!r}\n"})})
    version_arn, layer_arn = published["LayerVersionArn"], published["LayerArn"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer,
                                                    VersionNumber=published["Version"]))
    layer_shape = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                   rf":layer:{re.escape(layer)}")
    assert re.fullmatch(layer_shape, layer_arn), (
        f"PublishLayerVersion returned a LayerArn of {len(layer_arn)} characters that is not "
        "this layer's ARN"
    )
    assert version_arn == f"{layer_arn}:{published['Version']}", (
        f"the layer version ARN {version_arn!r} is not its layer ARN plus version "
        f"{published['Version']!r}"
    )

    role = ctx.unique_name("sim2real-layerarn-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(role)}",
                        role_arn), "CreateRole returned an ARN that is not this account's role"

    fn = ctx.unique_name("sim2real-layerarn-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, FunctionName=fn, Runtime="python3.13", Role=role_arn,
                     Handler="index.handler", Code={"ZipFile": _zip({"index.py": _HANDLER})},
                     Timeout=10, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    assert _marker(lam, fn) is None, "the function imports the layer module before any layer"

    code, message = _refusal(lambda: lam.update_function_configuration(
        FunctionName=fn, Layers=[layer_arn]))
    lead = (f"1 validation error detected: Value '[{layer_arn}]' at 'layers' failed to satisfy "
            "constraint: ")
    assert (code == "ValidationException" and message.startswith(lead)
            and message.endswith("Member must not be null]")), (
        f"UpdateFunctionConfiguration with an unversioned layer ARN answered {code!r}: {message!r}"
    )
    unchanged = lam.get_function_configuration(FunctionName=fn)
    assert not unchanged.get("Layers"), (
        f"the refused update left layers on the function: {unchanged.get('Layers')!r}"
    )
    assert _marker(lam, fn) is None, "the refused update still made the layer module importable"

    lam.update_function_configuration(FunctionName=fn, Layers=[version_arn])
    lam.get_waiter("function_updated_v2").wait(FunctionName=fn,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    attached = [entry["Arn"] for entry in
                lam.get_function_configuration(FunctionName=fn).get("Layers", [])]
    assert attached == [version_arn], f"the function reports layers {attached!r}"
    got = _marker(lam, fn)
    assert got == token, f"with the layer version attached the function imported {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
