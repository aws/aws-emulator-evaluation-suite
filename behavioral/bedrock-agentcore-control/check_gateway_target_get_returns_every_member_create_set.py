"""gateway-target-get-returns-every-member-create-set."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-get-returns-every-member-create-set"
GROUP = "representation"
SERVICES = ["bedrock-agentcore-control"]

_HANDLER = "def handler(event, context):\n    return {'echo': event.get('text', '')}\n"

_TOOL = {
    "name": "echo_text",
    "description": "Returns the text it was given",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string", "description": "Text to return"}},
        "required": ["text"],
    },
}


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(20.0, min(ceiling, left - 90.0))


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    })


def _role(ctx, iam, hint: str, service: str, statement: dict) -> str:
    """A role ``service`` may assume, holding one inline statement; teardown drops both."""
    role = ctx.unique_name(f"sim2real-gtm-{hint}-")[:64]
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust(service), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _quiet(lambda: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="scoped",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(
        lambda r=role: _quiet(lambda: iam.delete_role_policy(RoleName=r, PolicyName="scoped"), "NoSuchEntity")
    )
    return arn


def _quiet(undo, *gone: str) -> None:
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _retry_new_role(fn, codes: tuple):
    """Call ``fn`` until a just-created role is usable: at most 10 attempts, backing off."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _settled(ctx, read, what: str) -> dict:
    """Read until the status leaves CREATING/UPDATING; raise when the wait runs out."""
    stop = time.monotonic() + _budget(ctx, 240.0)
    while True:
        got = read()
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {got['status']!r} when the wait ran out")
        time.sleep(2)


def _delete_until_gone(read, delete, what: str) -> None:
    """Delete once the resource is settled, then wait for a not-found read."""
    stop = time.monotonic() + 240.0
    sent = False
    pause = 2.0
    status = None
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still {status!r} after the delete wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetGatewayTarget returns each member CreateGatewayTarget set (name, description, Lambda target and
    tool schema, credential provider, header allow-lists) exactly as given, and ListGatewayTargets agrees.
    """
    bac = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-gtm-fn-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"

    fn_role = _role(ctx, iam, "fn", "lambda.amazonaws.com", {
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*",
    })
    gw_role = _role(ctx, iam, "gw", "bedrock-agentcore.amazonaws.com", {
        "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn,
    })

    _retry_new_role(
        lambda: lam.create_function(
            FunctionName=fn_name, Runtime="python3.13", Handler="index.handler", Role=fn_role,
            Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
        ),
        ("InvalidParameterValueException",),
    )
    ctx.on_cleanup(
        lambda f=fn_name: _quiet(lambda: lam.delete_function(FunctionName=f), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    gateway = _retry_new_role(
        lambda: bac.create_gateway(
            name=ctx.unique_name("sim2real-gtm-gw-")[:48], roleArn=gw_role, protocolType="MCP",
            authorizerType="AWS_IAM", tags={"sim2real": CHECK},
        ),
        ("ValidationException", "AccessDeniedException"),
    )
    gw_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda g=gw_id: _delete_until_gone(
        lambda: bac.get_gateway(gatewayIdentifier=g), lambda: bac.delete_gateway(gatewayIdentifier=g),
        "gateway",
    ))
    gw = _settled(ctx, lambda: bac.get_gateway(gatewayIdentifier=gw_id), "gateway")
    assert gw["status"] == "READY", f"gateway settled in {gw['status']!r}, expected 'READY'"

    sent = {
        "name": ctx.unique_name("sim2real-gtm-t-")[:60],
        "description": "Echo tool backed by a Lambda function",
        "targetConfiguration": {"mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": [_TOOL]}}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
        "metadataConfiguration": {
            "allowedRequestHeaders": ["x-request-tenant"],
            "allowedResponseHeaders": ["x-response-trace"],
        },
    }
    made = bac.create_gateway_target(gatewayIdentifier=gw_id, **sent)
    target_id = made["targetId"]
    ctx.on_cleanup(lambda g=gw_id, t=target_id: _delete_until_gone(
        lambda: bac.get_gateway_target(gatewayIdentifier=g, targetId=t),
        lambda: bac.delete_gateway_target(gatewayIdentifier=g, targetId=t),
        "gateway target",
    ))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", target_id), (
        f"CreateGatewayTarget returned id {target_id!r}, expected 10 letters and digits"
    )

    got = _settled(ctx, lambda: bac.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id), "target")
    assert got["status"] == "READY", f"target settled in {got['status']!r}: {got.get('statusReasons')!r}"
    for member, value in sent.items():
        assert got.get(member) == value, f"GetGatewayTarget {member} is {got.get(member)!r}, the create set {value!r}"
    assert got["gatewayArn"] == gw["gatewayArn"], "the target names a different gateway from the one it was created under"

    pages = bac.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gw_id)
    items = [t for page in pages for t in page["items"]]
    assert [(t["targetId"], t["name"], t.get("description")) for t in items] == [
        (target_id, sent["name"], sent["description"])
    ], f"ListGatewayTargets under the new gateway shows {items!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
