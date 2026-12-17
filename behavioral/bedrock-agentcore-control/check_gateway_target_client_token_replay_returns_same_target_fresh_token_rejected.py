"""gateway-target-client-token-replay-returns-same-target-fresh-token-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-target-client-token-replay-returns-same-target-fresh-token-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control", "iam", "lambda", "logs"]

_HANDLER = "def handler(event, context):\n    return {'echo': event}\n"


def _role(ctx, iam, principal: str, inline: dict | None) -> str:
    """A role ``principal`` may assume, with ``inline`` as its only permissions."""
    role_name = ctx.unique_name("sim2real-gtk-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=role_name, PolicyName="target-access", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(lambda: _gone_ok(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="target-access"), "NoSuchEntity"
        ))
    return arn


def _gone_ok(undo, *gone_codes: str) -> None:
    """Run ``undo``; only the named not-found codes mean it was already undone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _clear_log_group(logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + 60
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for 60 s")
            time.sleep(2)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _with_fresh_role(call, attempts: int = 8):
    """Retry ``call`` while a role created moments ago is still refused as unusable."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException", "ValidationException"):
                raise
            if attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause *= 2
    raise AssertionError("unreachable")


def _status_wait(read, busy: tuple[str, ...], what: str, timeout_s: float = 240):
    deadline = time.monotonic() + timeout_s
    while True:
        item = read()
        if item["status"] not in busy:
            return item
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {item['status']!r} after {timeout_s} s")
        time.sleep(2)


def _gone_wait(read, what: str, timeout_s: float = 240) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} {timeout_s} s after its delete")
        time.sleep(2)


def _drop_gateway(bac, gateway_id: str) -> None:
    _gone_ok(lambda: bac.delete_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException")
    _gone_wait(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), "gateway")


def _drop_target(bac, gateway_id: str, target_id: str) -> None:
    _gone_ok(lambda: bac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
             "ResourceNotFoundException")
    _gone_wait(lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id), "target")


def _own_targets(bac, gateway_id: str) -> list[dict]:
    pages = bac.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
    return [t for page in pages for t in page["items"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateGatewayTarget repeated with its client token returns the first target and adds none,
    while the same request under a new token is refused as a duplicate name, so only the token
    makes a retried create safe.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    bac = ctx.client("bedrock-agentcore-control")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn_name = ctx.unique_name("sim2real-gtk-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _with_fresh_role(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.12", Role=fn_role, Handler="index.handler",
        Code={"ZipFile": _zip()}, Tags={"sim2real": CHECK},
    ))["FunctionArn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                                    "ResourceNotFoundException"))

    gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    })
    gateway_id = _with_fresh_role(lambda: bac.create_gateway(
        name=ctx.unique_name("sim2real-gtk-gw-"), roleArn=gw_role, authorizerType="AWS_IAM",
        protocolType="MCP", tags={"sim2real": CHECK},
    ))["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(bac, gateway_id))
    gateway = _status_wait(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), ("CREATING",), "gateway")
    assert gateway["status"] == "READY", f"gateway settled in {gateway['status']!r}, not READY"

    target_name = ctx.unique_name("sim2real-gtk-t-")
    request = {
        "gatewayIdentifier": gateway_id,
        "name": target_name,
        "targetConfiguration": {"mcp": {"lambda": {
            "lambdaArn": fn_arn,
            "toolSchema": {"inlinePayload": [{
                "name": "echo",
                "description": "Returns its input unchanged.",
                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                                "required": ["text"]},
            }]},
        }}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }
    token = uuid.uuid4().hex + "a"
    # The gateway role may not be assumable yet; a retry under the same token is safe.
    first = _with_fresh_role(lambda: bac.create_gateway_target(clientToken=token, **request))
    target_id = first["targetId"]
    ctx.on_cleanup(lambda: _drop_target(bac, gateway_id, target_id))

    replay = bac.create_gateway_target(clientToken=token, **request)
    if replay["targetId"] != target_id:
        ctx.on_cleanup(lambda tid=replay["targetId"]: _drop_target(bac, gateway_id, tid))
    assert replay["targetId"] == target_id, "the replayed client token produced a second target id"
    assert replay["name"] == target_name, f"the replay answered for {replay['name']!r}, not {target_name!r}"

    settled = _status_wait(
        lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        ("CREATING", "UPDATING", "SYNCHRONIZING"), "target",
    )
    assert settled["status"] == "READY", f"target settled in {settled['status']!r}, not READY"

    try:
        dup = bac.create_gateway_target(clientToken=uuid.uuid4().hex + "b", **request)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        ctx.on_cleanup(lambda tid=dup["targetId"]: _drop_target(bac, gateway_id, tid))
        raise AssertionError("a fresh client token with a taken target name was accepted")
    assert code == "ConflictException", f"a fresh token with a taken name was refused as {code!r}"
    # The message names the taken target between a fixed prefix and suffix.
    assert message.startswith("A target with name '") and message.endswith("' already exists in this gateway"), (
        f"the duplicate-name refusal read {message!r}"
    )

    listed = _own_targets(bac, gateway_id)
    assert [t["targetId"] for t in listed] == [target_id], (
        f"the gateway holds {len(listed)} targets after one create, one replay and one refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
