"""create-function-naming-a-layer-whose-get-layer-version-is-denied-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-naming-a-layer-whose-get-layer-version-is-denied-rejected"
GROUP = "layer-permissions"
SERVICES = ["iam", "lambda", "sts"]

_RUNTIME = "python3.12"
_SESSION = "fn-creator"
_SOURCE = """\
import os


def handler(event, context):
    names = sorted(n for n in os.listdir("/opt") if n.startswith("piece-"))
    return {n: open(os.path.join("/opt", n)).read() for n in names}
"""


def _archive(entries: dict[str, str]) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, text in entries.items():
            zf.writestr(path, text)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes mean it was already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead, quoting it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _retry_while(call, waits_on: set):
    """``call()``, retried with backoff while it answers one of ``waits_on``: what a fresh role or
    policy answers until IAM has propagated it, which no API reports."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            pair = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if pair not in waits_on or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 8))


def _new_role(ctx, iam, principal: dict, prefix: str, statements: list | None) -> tuple[str, str]:
    """A tagged role ``principal`` may assume, with ``statements`` inline; returns (name, ARN)."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="sim2real-create",
                            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-create"),
                                 "NoSuchEntity"))
    return name, arn


def _session(ctx, sts, role_name: str, role_arn: str):
    """(lambda client, session ARN) for a session on ``role_arn``, once its trust has propagated."""
    me = sts.get_caller_identity()["Arn"]
    creds = _retry_while(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        {("AccessDenied", f"User: {me} is not authorized to perform: sts:AssumeRole on resource: {role_arn}")})
    signed = {"aws_access_key_id": creds["AccessKeyId"], "aws_secret_access_key": creds["SecretAccessKey"],
              "aws_session_token": creds["SessionToken"]}
    return ctx.client("lambda", creds=signed), f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"


def _layer(ctx, lam, piece: str) -> str:
    """A layer version holding ``/opt/piece-<piece>``; returns its version ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-pc{piece}-")
    out = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _archive({f"piece-{piece}": piece})},
                                    CompatibleRuntimes=[_RUNTIME])
    ctx.on_cleanup(lambda n=name, v=out["Version"]: lam.delete_layer_version(LayerName=n, VersionNumber=v))
    return out["LayerVersionArn"]


def _create_as(ctx, lam, caller, session_arn: str, exec_arn: str, name: str, layers: list[str]) -> None:
    """CreateFunction signed as ``caller``, retried only while the session's grants or the
    execution role's trust are still propagating; the function is deleted at cleanup."""
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    propagating = {
        ("AccessDeniedException",
         f"User: {session_arn} is not authorized to perform: lambda:CreateFunction on resource: {fn_arn} "
         "because no identity-based policy allows the lambda:CreateFunction action"),
        ("InvalidParameterValueException", "The role defined for the function cannot be assumed by Lambda."),
    }
    _retry_while(lambda: caller.create_function(
        FunctionName=name, Runtime=_RUNTIME, Role=exec_arn, Handler="index.handler", Timeout=10,
        Code={"ZipFile": _archive({"index.py": _SOURCE})}, Layers=layers, Tags={"sim2real": CHECK}), propagating)
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _pieces(lam, name: str) -> dict:
    out = lam.invoke(FunctionName=name, Payload=b"{}")
    body = json.loads(out["Payload"].read())
    assert out["StatusCode"] == 200 and "FunctionError" not in out, f"{name} failed: {body!r}"
    return body


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateFunction naming a layer version the caller is explicitly denied lambda:GetLayerVersion on
    is refused and creates nothing, while a caller without the deny creates the same function and it
    reads both layers' files.
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/debugging.html
    """
    iam, lam, sts = ctx.client("iam"), ctx.client("lambda"), ctx.client("sts")

    _, exec_arn = _new_role(ctx, iam, {"Service": "lambda.amazonaws.com"}, "sim2real-xsvc-pcexec-", None)
    free = _layer(ctx, lam, "free")
    held = _layer(ctx, lam, "held")
    target = ctx.unique_name("sim2real-xsvc-pcfn-")
    neighbour = ctx.unique_name("sim2real-xsvc-pcnb-")
    fn_prefix = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:sim2real-xsvc-pc"
    allow = [
        {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:TagResource"], "Resource": f"{fn_prefix}*"},
        {"Effect": "Allow", "Action": "lambda:GetLayerVersion", "Resource": [free, held]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": exec_arn},
    ]
    deny = {"Effect": "Deny", "Action": "lambda:GetLayerVersion", "Resource": held}
    # Two callers made side by side, identical but for the deny on one layer version.
    denied_name, denied_role = _new_role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                                         "sim2real-xsvc-pcdeny-", allow + [deny])
    permitted_name, permitted_role = _new_role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                                               "sim2real-xsvc-pcperm-", allow)
    denied, denied_arn = _session(ctx, sts, denied_name, denied_role)
    permitted, permitted_arn = _session(ctx, sts, permitted_name, permitted_role)

    _create_as(ctx, lam, denied, denied_arn, exec_arn, neighbour, [free])
    assert _pieces(lam, neighbour) == {"piece-free": "free"}, "the denied caller's function with the free layer misread it"

    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=target), "ResourceNotFoundException"))
    got = _refusal(lambda: denied.create_function(
        FunctionName=target, Runtime=_RUNTIME, Role=exec_arn, Handler="index.handler", Timeout=10,
        Code={"ZipFile": _archive({"index.py": _SOURCE})}, Layers=[free, held], Tags={"sim2real": CHECK}))
    want = ("AccessDeniedException",
            f"User: {denied_arn} is not authorized to perform: lambda:GetLayerVersion on resource: {held} "
            "with an explicit deny in an identity-based policy")
    assert got == want, f"creating with the denied layer answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: lam.get_function(FunctionName=target))
    gone = ("ResourceNotFoundException",
            f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{target}")
    assert absent == gone, f"after the refusal GetFunction answered {absent!r}, expected {gone!r}"

    _create_as(ctx, lam, permitted, permitted_arn, exec_arn, target, [free, held])
    cfg = lam.get_function_configuration(FunctionName=target)
    listed = [layer["Arn"] for layer in cfg.get("Layers", [])]
    assert listed == [free, held], f"the permitted caller's function lists {len(listed)} layer(s), expected 2"
    seen = _pieces(lam, target)
    assert seen == {"piece-free": "free", "piece-held": "held"}, f"the permitted caller's function reads {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
