"""lambda-layer-condition-key-refuses-an-update-adding-an-unlisted-layer."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-layer-condition-key-refuses-an-update-adding-an-unlisted-layer"
GROUP = "layer-condition-key"
SERVICES = ["iam", "lambda", "sts"]

_RUNTIME = "python3.13"
_SESSION = "layer-gate"
_HANDLER_SOURCE = """\
import glob
import os


def handler(event, context):
    found = {}
    for path in sorted(glob.glob("/opt/mark-*.txt")):
        with open(path) as fh:
            found[os.path.basename(path)] = fh.read()
    return found
"""


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, body in files.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _role(ctx, iam, trust_principal: dict, prefix: str) -> tuple[str, str]:
    """A role ``trust_principal`` may assume, holding no policy yet; returns (name, ARN)."""
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _publish_layer(ctx, lam, mark: str) -> str:
    """A layer version holding ``/opt/mark-<mark>.txt``; returns its version ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-lyr{mark}-")
    out = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({f"mark-{mark}.txt": mark})},
                                    CompatibleRuntimes=[_RUNTIME])
    ctx.on_cleanup(lambda n=name, v=out["Version"]: lam.delete_layer_version(LayerName=n, VersionNumber=v))
    return out["LayerVersionArn"]


def _create_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while Lambda cannot yet assume the fresh execution role."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip({"index.py": _HANDLER_SOURCE})}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _settled_layers(lam, name: str) -> list[str]:
    """The function's layer version ARNs once its last update has finished."""
    lam.get_waiter("function_updated_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    cfg = lam.get_function_configuration(FunctionName=name)
    assert cfg["LastUpdateStatus"] == "Successful", f"the last update ended {cfg['LastUpdateStatus']!r}"
    return [layer["Arn"] for layer in cfg.get("Layers", [])]


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _retry_while(ctx, call, waits_on: set):
    """``call()``, retried with backoff while it answers one of ``waits_on``, the refusals a fresh
    role or policy gives until it takes effect (IAM exposes no state to poll)."""
    deadline = time.monotonic() + _bounded(ctx, float("inf"))
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            wait = min(2 * 2 ** attempt, 8)
            if got not in waits_on or attempt == 9 or time.monotonic() + wait > deadline:
                raise
            time.sleep(wait)


def _caller(ctx, iam, sts, statements: list, prefix: str):
    """A lambda client signed as a session of a fresh role holding ``statements``; returns
    (client, session ARN)."""
    name, arn = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"}, prefix)
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-layers",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-layers"),
                             "NoSuchEntity"))
    me = sts.get_caller_identity()["Arn"]
    creds = _retry_while(
        ctx,
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION)["Credentials"],
        {("AccessDenied", f"User: {me} is not authorized to perform: sts:AssumeRole on resource: {arn}")})
    client = ctx.client("lambda", creds={
        "aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})
    return client, f"arn:aws:sts::{ctx.account}:assumed-role/{name}/{_SESSION}"


def _first_use(ctx, fn_arn: str, session_arn: str, call):
    """The first call a fresh session makes, retried while its grants are not yet effective."""
    def unallowed(action: str, resource: str) -> tuple[str, str]:
        return ("AccessDeniedException",
                f"User: {session_arn} is not authorized to perform: {action} on resource: {resource} "
                f"because no identity-based policy allows the {action} action")
    return _retry_while(ctx, call, {unallowed("lambda:UpdateFunctionConfiguration", fn_arn)})


def _invoke(lam, name: str) -> dict:
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, f"invoke answered {out.get('FunctionError')!r}: {body!r}"
    return body


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An allow on UpdateFunctionConfiguration conditioned with ForAllValues:StringLike on lambda:Layer
    admits only listed layers: an update adding an unlisted one is refused and changes nothing,
    while a caller allowed without the condition makes the identical update.
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/permissions-user-layer.html
    """
    iam, lam, sts = ctx.client("iam"), ctx.client("lambda"), ctx.client("sts")
    fn = ctx.unique_name("sim2real-xsvc-lyrfn-")

    _, exec_arn = _role(ctx, iam, {"Service": "lambda.amazonaws.com"}, "sim2real-xsvc-lyrexec-")
    listed = _publish_layer(ctx, lam, "listed")
    other = _publish_layer(ctx, lam, "other")
    fn_arn = _create_function(ctx, lam, fn, exec_arn)
    listed_name = listed.rsplit(":", 1)[0].rsplit(":", 1)[1]

    reads = [{"Effect": "Allow", "Action": ["lambda:GetFunctionConfiguration", "lambda:GetLayerVersion"],
              "Resource": [fn_arn, listed, other]}]
    update = {"Effect": "Allow", "Action": "lambda:UpdateFunctionConfiguration", "Resource": fn_arn}
    gated = dict(update, Condition={"ForAllValues:StringLike": {
        "lambda:Layer": [f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{listed_name}:*"]}})
    # Two callers made side by side, identical but for the condition on the update grant.
    gate, gate_arn = _caller(ctx, iam, sts, reads + [gated], "sim2real-xsvc-lyrgate-")
    plain, plain_arn = _caller(ctx, iam, sts, reads + [update], "sim2real-xsvc-lyrplain-")

    _first_use(ctx, fn_arn, gate_arn, lambda: gate.update_function_configuration(FunctionName=fn, Layers=[listed]))
    assert _settled_layers(lam, fn) == [listed], "the listed layer did not attach"
    assert _invoke(lam, fn) == {"mark-listed.txt": "listed"}, "the function did not read the listed layer's file"

    refused = _code_and_message(lambda: gate.update_function_configuration(FunctionName=fn, Layers=[listed, other]))
    expected = ("AccessDeniedException",
                f"User: {gate_arn} is not authorized to perform: lambda:UpdateFunctionConfiguration on resource: "
                f"{fn_arn} because no identity-based policy allows the lambda:UpdateFunctionConfiguration action")
    assert refused == expected, f"adding the unlisted layer answered {refused!r}, expected {expected!r}"

    layers = _settled_layers(lam, fn)
    assert layers == [listed], f"after the refusal the function lists {len(layers)} layer(s), expected only the listed one"
    seen = _invoke(lam, fn)
    assert seen == {"mark-listed.txt": "listed"}, f"after the refusal the function reads {seen!r}"

    _first_use(ctx, fn_arn, plain_arn, lambda: plain.update_function_configuration(FunctionName=fn, Layers=[listed, other]))
    layers = _settled_layers(lam, fn)
    assert layers == [listed, other], f"without the condition the function lists {len(layers)} layer(s), expected 2"
    seen = _invoke(lam, fn)
    assert seen == {"mark-listed.txt": "listed", "mark-other.txt": "other"}, f"with both layers the function reads {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
