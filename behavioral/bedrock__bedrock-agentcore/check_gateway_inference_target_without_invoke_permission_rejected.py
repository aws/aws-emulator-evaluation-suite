"""gateway-inference-target-without-invoke-permission-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import quote, urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-inference-target-without-invoke-permission-rejected"
GROUP = "gateway-inference-targets"
SERVICES = ["bedrock", "bedrock-agentcore"]

_MODEL = "amazon.nova-lite-v1:0"
_PROMPT = {
    "messages": [{"role": "user", "content": [{"text": "Count from one to fifty in English words."}]}],
    "inferenceConfig": {"maxTokens": 5},
}


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """InvokeModel through a gateway inference target carries Bedrock's AccessDeniedException back when
    the gateway role lacks bedrock:InvokeModel, refuses an id no target serves, and works once granted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-inference-invokemodel.html
    """
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")
    control = ctx.client("bedrock-agentcore-control")
    creds = _frozen(ctx.client("bedrock-agentcore"))

    model = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]
    partition = model["modelArn"].split(":")[1]
    base, target, role_name = _gateway_with_bedrock_target(ctx, iam, control, partition, [])

    denied = _signed(ctx, base, creds, "POST", _invoke_path(_MODEL), _PROMPT)
    kind = denied.headers.get("x-amzn-ErrorType", "").split(":")[0]
    assert (denied.status_code, kind) == (403, "AccessDeniedException"), (
        f"without bedrock:InvokeModel the call answered {denied.status_code} {kind!r}, "
        "expected 403 'AccessDeniedException'"
    )
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/gateway-session-invocation"
    masked = denied.json()["Message"].replace(caller, "<gateway role session>")
    assert masked == (
        "User: <gateway role session> is not authorized to perform: bedrock:InvokeModel on resource: "
        f"{model['modelArn']} because no identity-based policy allows the bedrock:InvokeModel action"
    ), f"the denial message was {masked!r}"
    assert "output" not in denied.json(), f"the denied call still carried model output: {denied.text[:300]!r}"

    missing = "amazon.nova-none-v9:0"
    unrouted = _signed(ctx, base, creds, "POST", _invoke_path(missing), _PROMPT)
    assert (unrouted.status_code, unrouted.json()) == (
        404, {"message": f"Model '{missing}' not found on any target."}
    ), f"an unserved model id answered {unrouted.status_code}: {unrouted.text[:300]!r}"
    assert unrouted.headers.get("x-amzn-errortype") == "ResourceNotFoundException", (
        f"unserved model error type {unrouted.headers.get('x-amzn-errortype')!r}"
    )

    iam.put_role_policy(RoleName=role_name, PolicyName="invoke", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model["modelArn"]}],
    }))
    ctx.on_cleanup(_ignore(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke"), "NoSuchEntity"
    ))
    granted = _until_invokable(ctx, base, creds, _invoke_path(_MODEL), _PROMPT)
    assert granted.status_code == 200, (
        f"with bedrock:InvokeModel granted the call answered {granted.status_code}: {granted.text[:300]!r}"
    )
    assert granted.json()["output"]["message"]["role"] == "assistant", (
        f"the granted call returned {granted.text[:300]!r}"
    )


def _gateway_with_bedrock_target(ctx, iam, control, partition, statements):
    """A gateway whose role may discover Bedrock models, with one bedrock-runtime connector target."""
    role_name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    # The account itself is trusted too, so the check can see the trust take effect before use.
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }, {
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # Model discovery reads the Bedrock catalog and the account's model listings.
    discover = {"Effect": "Allow", "Action": ["bedrock:List*", "bedrock:Get*"], "Resource": "*"}
    iam.put_role_policy(RoleName=role_name, PolicyName="access", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [discover, *statements],
    }))
    ctx.on_cleanup(_ignore(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="access"), "NoSuchEntity"
    ))
    _until_assumable(ctx, role_arn)
    made = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-")[:48], roleArn=role_arn, protocolType="MCP",
        authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    status = _poll(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), "gateway creation", _budget(ctx, 180),
    )
    assert status == "READY", f"gateway settled in {status!r}, expected 'READY'"
    assert not (bad := ctx.published_url_mismatch(made["gatewayUrl"])), bad
    target = ctx.unique_name("sim2real-inf-")[:40]
    config = {"inference": {"connector": {"source": {"connectorId": "bedrock-runtime"}}}}
    _new_target(ctx, control, gateway_id, target, config)
    return ctx.endpoint_url(made["gatewayUrl"]), target, role_name


def _until_assumable(ctx, role_arn):
    """Assume the new role until its trust takes effect; IAM reports no propagation."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget(ctx, 90)
    pause = 1.0
    while True:
        try:
            sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-trust-ready", DurationSeconds=900)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _new_target(ctx, control, gateway_id, name, config):
    """Create the target once and wait for model discovery to settle it."""
    target_id = _create_target(control, gateway_id, name, config)
    got = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"), "target creation",
        _budget(ctx, 180),
    )
    assert got["status"] == "READY", (
        f"inference target settled in {got['status']!r} ({got.get('statusReasons')!r}), expected 'READY'"
    )


def _create_target(control, gateway_id, name, config):
    for attempt in range(10):
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gateway_id, name=name, targetConfiguration=config,
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            # A just-created role can take a few seconds to become assumable.
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in text:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _signed(ctx, base, creds, method, path, body=None):
    """One SigV4-signed request to a path on the gateway's published host."""
    parts = urlparse(base)
    url = f"{parts.scheme}://{parts.netloc}{path}"
    data = json.dumps(body) if body is not None else None
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    return requests.request(
        method, url, data=data, headers=dict(req.headers.items()), verify=ctx.http_verify, timeout=60,
    )


def _invoke_path(model):
    return f"/inference/model/{quote(model, safe='')}/invoke"


def _until_invokable(ctx, base, creds, path, body):
    """Invoke until the role's new InvokeModel grant takes effect; IAM reports no propagation."""
    pause = 2.0
    for attempt in range(10):
        resp = _signed(ctx, base, creds, "POST", path, body)
        if resp.status_code != 403 or attempt == 9:
            return resp
        time.sleep(pause)
        pause = min(pause * 2, 16)
    return resp


def _ignore(undo, *gone):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _poll(read, done, what, budget_s):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 60.0))


def _settle_then_delete(ctx, read, delete, what):
    """Delete once the resource is out of a transitional state, then wait until it reads not found."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 300) - 10)
    sent = False
    while True:
        try:
            status = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: {what} still reads {status!r}")
        time.sleep(2)


def _drop_gateway(ctx, control, gateway_id):
    try:
        ids = [
            t["targetId"]
            for page in control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
            for t in page["items"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in ids:
        _settle_then_delete(
            ctx,
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            "gateway target",
        )
    _settle_then_delete(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "gateway",
    )


def _frozen(client):
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
