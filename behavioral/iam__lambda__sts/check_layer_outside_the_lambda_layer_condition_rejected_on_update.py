"""layer-outside-the-lambda-layer-condition-rejected-on-update."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-outside-the-lambda-layer-condition-rejected-on-update"
GROUP = "layer-permissions"
SERVICES = ["iam", "lambda", "sts"]

_RUNTIME = "python3.13"

# Returns the names of the files every attached layer extracted into /opt/conditioned.
_CODE = """\
import os


def handler(event, context):
    root = "/opt/conditioned"
    return sorted(os.listdir(root)) if os.path.isdir(root) else []
"""


def _zip_of(entries: dict) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in entries.items():
            zf.writestr(path, text)
    return raw.getvalue()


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


def _denial(fn):
    """``(code, message)`` raised by ``fn``; an accepted call raises AssertionError instead."""
    try:
        answer = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message")
    raise AssertionError(f"expected AccessDeniedException, the call was accepted: {answer!r}")


def _layer(lam, ctx, tag: str):
    """A layer whose single version holds conditioned/<tag>; its version is deleted at cleanup."""
    name = ctx.unique_name(f"sim2real-xsvc-cond{tag}-")
    pub = lam.publish_layer_version(
        LayerName=name, Content={"ZipFile": _zip_of({f"conditioned/{tag}": tag})},
        CompatibleRuntimes=[_RUNTIME], Description="sim2real layer for a condition-key check")
    ver = pub["Version"]
    ctx.on_cleanup(lambda n=name, v=ver: lam.delete_layer_version(LayerName=n, VersionNumber=v))
    return name, pub["LayerVersionArn"]


def _role(iam, ctx, prefix: str, principal: dict) -> str:
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name


def _deploy(lam, ctx, role_arn: str):
    """The function, created once its fresh execution role becomes assumable."""
    name = ctx.unique_name("sim2real-xsvc-condfn-")
    tries = 0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip_of({"main.py": _CODE})}, Timeout=10,
                Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            tries += 1
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or tries >= 10:
                raise
            time.sleep(min(2 ** tries, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _scoped_policy(fn_arn: str, layer_arns: list, permitted: list) -> str:
    """Update the function only while every layer it names matches one of ``permitted``."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:GetFunctionConfiguration", "Resource": fn_arn},
        {"Effect": "Allow", "Action": "lambda:GetLayerVersion", "Resource": layer_arns},
        {"Effect": "Allow", "Action": "lambda:UpdateFunctionConfiguration", "Resource": fn_arn,
         "Condition": {"ForAllValues:StringLike": {"lambda:Layer": permitted}}},
    ]})


def _session(ctx, iam, sts, policy: str):
    """Assume a fresh role carrying ``policy``; returns (its lambda client, its caller ARN)."""
    name = _role(iam, ctx, "sim2real-xsvc-condcaller-",
                 {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    iam.put_role_policy(RoleName=name, PolicyName="layer-scope", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="layer-scope"), "NoSuchEntity"))
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=f"arn:aws:iam::{ctx.account}:role/{name}",
                                RoleSessionName="condition-caller")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    keys = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}
    return ctx.client("lambda", creds=keys), ctx.client("sts", creds=keys).get_caller_identity()["Arn"]


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def _first_grant(ctx, call):
    """Retry ``call`` while a role's new inline policy has not yet taken effect (ten tries)."""
    deadline = time.monotonic() + _bounded(ctx, float("inf"))
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            wait = min(2 ** attempt, 10)
            if (exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9
                    or time.monotonic() + wait > deadline):
                raise
            time.sleep(wait)
    raise AssertionError("unreachable")


def _attached(lam, fn: str) -> list:
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    conf = lam.get_function_configuration(FunctionName=fn)
    assert conf["LastUpdateStatus"] == "Successful", (
        f"LastUpdateStatus is {conf['LastUpdateStatus']!r}, expected 'Successful'")
    return [entry["Arn"] for entry in conf.get("Layers", [])]


def _files(lam, fn: str) -> list:
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    raw = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke returned status {resp['StatusCode']!r} with {raw[:300]!r}")
    return json.loads(raw)


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """An UpdateFunctionConfiguration grant conditioned on lambda:Layer refuses a layer list with one
    layer outside the condition and leaves the function as it was; a twin grant naming both layers
    applies the same list.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/permissions-user-layer.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    inside, inside_arn = _layer(lam, ctx, "inside")
    outside, outside_arn = _layer(lam, ctx, "outside")
    exec_role = _role(iam, ctx, "sim2real-xsvc-condexec-", {"Service": "lambda.amazonaws.com"})
    fn, fn_arn = _deploy(lam, ctx, f"arn:aws:iam::{ctx.account}:role/{exec_role}")

    def pattern(name: str) -> str:
        return f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{name}:*"

    layers = [inside_arn, outside_arn]
    narrow_lam, narrow_caller = _session(
        ctx, iam, sts, _scoped_policy(fn_arn, layers, [pattern(inside)]))
    wide_lam, _ = _session(
        ctx, iam, sts, _scoped_policy(fn_arn, layers, [pattern(inside), pattern(outside)]))

    # The layer the condition names attaches through the narrow grant.
    _first_grant(ctx, lambda: narrow_lam.update_function_configuration(
        FunctionName=fn, Layers=[inside_arn]))
    assert _attached(lam, fn) == [inside_arn], "the conditioned layer did not attach"
    seen = _files(lam, fn)
    assert seen == ["inside"], f"with the conditioned layer the function lists {seen!r}"

    got = _denial(lambda: narrow_lam.update_function_configuration(
        FunctionName=fn, Layers=[inside_arn, outside_arn]))
    want = ("AccessDeniedException",
            f"User: {narrow_caller} is not authorized to perform: "
            f"lambda:UpdateFunctionConfiguration on resource: {fn_arn} because no "
            f"identity-based policy allows the lambda:UpdateFunctionConfiguration action")
    assert got == want, f"a layer outside the condition answered {got!r}, expected {want!r}"

    now = _attached(lam, fn)
    assert now == [inside_arn], f"the refused update left the layers as {now!r}"
    seen = _files(lam, fn)
    assert seen == ["inside"], f"after the refusal the function lists {seen!r}"

    _first_grant(ctx, lambda: wide_lam.update_function_configuration(
        FunctionName=fn, Layers=[inside_arn, outside_arn]))
    now = _attached(lam, fn)
    assert now == [inside_arn, outside_arn], f"the wide grant's update left layers {now!r}"
    seen = _files(lam, fn)
    assert seen == ["inside", "outside"], f"with both layers the function lists {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
