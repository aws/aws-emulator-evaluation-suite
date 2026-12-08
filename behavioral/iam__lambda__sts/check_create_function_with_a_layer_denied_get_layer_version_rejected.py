"""create-function-with-a-layer-denied-get-layer-version-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-with-a-layer-denied-get-layer-version-rejected"
GROUP = "layer-permissions"
SERVICES = ["iam", "lambda", "sts"]

_RUNTIME = "python3.13"

# Echoes the content of the file the layer put at /opt/payload.txt, or None without it.
_ENTRY = """\
def handler(event, context):
    try:
        with open("/opt/payload.txt") as fh:
            return fh.read()
    except FileNotFoundError:
        return None
"""


def _pack(members: dict) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        for member, content in members.items():
            zf.writestr(member, content)
    return data.getvalue()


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


def _refused(call):
    """The ``(code, message)`` ``call`` is refused with; acceptance raises AssertionError."""
    try:
        accepted = call()
    except ClientError as exc:
        body = exc.response["Error"]
        return body.get("Code"), body.get("Message")
    raise AssertionError(f"the call should have been refused, it returned {accepted!r}")


def _make_role(iam, ctx, prefix: str, trusted: dict, policy: str | None = None) -> str:
    """A tagged role trusting ``trusted``, with ``policy`` inline when given; returns its ARN."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trusted, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="create-with-layer", PolicyDocument=policy)
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="create-with-layer"),
            "NoSuchEntity"))
    return arn


def _creator_policy(fn_arn: str, exec_arn: str, layer_pattern: str, deny_layer: bool) -> str:
    statements = [
        {"Effect": "Allow",
         "Action": ["lambda:CreateFunction", "lambda:TagResource",
                    "lambda:GetFunctionConfiguration"],
         "Resource": fn_arn},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn},
        {"Effect": "Allow", "Action": "lambda:GetLayerVersion", "Resource": layer_pattern},
    ]
    if deny_layer:
        statements.append({"Effect": "Deny", "Action": "lambda:GetLayerVersion",
                           "Resource": layer_pattern})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _assume(ctx, sts, role_arn: str):
    """A lambda client and caller ARN for a session of ``role_arn``, once its trust propagates."""
    for attempt in range(10):
        try:
            cred = sts.assume_role(RoleArn=role_arn, RoleSessionName="function-creator")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    c = cred["Credentials"]
    keys = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}
    return ctx.client("lambda", creds=keys), cred["AssumedRoleUser"]["Arn"]


def _create(client, name: str, exec_arn: str, layer_arn: str):
    return client.create_function(
        FunctionName=name, Runtime=_RUNTIME, Role=exec_arn, Handler="entry.handler",
        Code={"ZipFile": _pack({"entry.py": _ENTRY})}, Layers=[layer_arn], Timeout=10,
        Tags={"sim2real": CHECK})


def _past_access_denied(read):
    """The first refusal of ``read`` other than AccessDenied, waited for over ten tries at most."""
    for attempt in range(10):
        got = _refused(read)
        if got[0] != "AccessDeniedException" or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refused_once_role_is_ready(call):
    """``_refused(call)``, repeated while the execution role is not yet assumable (ten tries)."""
    for attempt in range(10):
        got = _refused(call)
        if got[0] != "InvalidParameterValueException" or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _retry_fresh_grants(call):
    """Retry while a just-created role is refused: its policy or its pass to Lambda (ten tries)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "InvalidParameterValueException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateFunction naming a layer the caller is denied lambda:GetLayerVersion on is refused and no
    function exists; a twin caller without the deny creates it, and it reads the layer's file.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/adding-layers.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/debugging.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    layer = ctx.unique_name("sim2real-xsvc-cfly-")
    content = f"bytes of {layer}"
    published = lam.publish_layer_version(
        LayerName=layer, Content={"ZipFile": _pack({"payload.txt": content})},
        CompatibleRuntimes=[_RUNTIME], Description="sim2real layer for a create-permission check")
    version = published["Version"]
    ctx.on_cleanup(lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version))
    layer_arn = published["LayerVersionArn"]
    layer_pattern = f"arn:aws:lambda:{ctx.region}:{ctx.account}:layer:{layer}:*"

    exec_arn = _make_role(iam, ctx, "sim2real-xsvc-cfexec-", {"Service": "lambda.amazonaws.com"})
    fn = ctx.unique_name("sim2real-xsvc-cffn-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    account_root = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    denied_role = _make_role(iam, ctx, "sim2real-xsvc-cfden-", account_root,
                             _creator_policy(fn_arn, exec_arn, layer_pattern, True))
    allowed_role = _make_role(iam, ctx, "sim2real-xsvc-cfok-", account_root,
                              _creator_policy(fn_arn, exec_arn, layer_pattern, False))
    denied_lam, denied_caller = _assume(ctx, sts, denied_role)
    allowed_lam, _ = _assume(ctx, sts, allowed_role)

    # Registered first so a create that is wrongly accepted is still removed.
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    # The denied caller's grants are in effect once its read of the absent function is not-found.
    ready = _past_access_denied(lambda: denied_lam.get_function_configuration(FunctionName=fn))
    absent = ("ResourceNotFoundException", f"Function not found: {fn_arn}")
    assert ready == absent, f"the creator's read of the absent function answered {ready!r}"
    got = _refused_once_role_is_ready(lambda: _create(denied_lam, fn, exec_arn, layer_arn))
    want = ("AccessDeniedException",
            f"User: {denied_caller} is not authorized to perform: lambda:GetLayerVersion on "
            f"resource: {layer_arn} with an explicit deny in an identity-based policy")
    assert got == want, f"CreateFunction with the denied layer answered {got!r}, expected {want!r}"

    missing = _refused(lambda: lam.get_function(FunctionName=fn))
    assert missing == absent, (
        f"after the refused create GetFunction answered {missing!r}")

    made = _retry_fresh_grants(lambda: _create(allowed_lam, fn, exec_arn, layer_arn))
    assert made["FunctionArn"] == fn_arn, f"the twin created {made['FunctionArn']!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    layers = [entry["Arn"] for entry in
              lam.get_function_configuration(FunctionName=fn).get("Layers", [])]
    assert layers == [layer_arn], f"the created function carries layers {layers!r}"

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    body = out["Payload"].read()
    assert out["StatusCode"] == 200 and "FunctionError" not in out, (
        f"invoke failed with status {out['StatusCode']!r}: {body[:300]!r}")
    assert json.loads(body) == content, f"the function read {body[:300]!r} from /opt/payload.txt"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
