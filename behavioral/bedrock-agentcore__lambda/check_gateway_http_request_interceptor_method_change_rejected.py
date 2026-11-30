"""gateway-http-request-interceptor-method-change-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-http-request-interceptor-method-change-rejected"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# Behind its function URL, the target marks its own function with the order it served and answers
# with the method, path, body and stamp header of the request the gateway forwarded.
_TARGET_SOURCE = '''
import base64
import json

import boto3

_LAMBDA = getattr(boto3, "client")("lambda")


def handler(event, context):
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")
    headers = event.get("headers") or {}
    _LAMBDA.tag_resource(
        Resource=context.invoked_function_arn, Tags={"served-" + json.loads(body)["order"]: "yes"}
    )
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "method": event["requestContext"]["http"]["method"],
            "path": event.get("rawPath"),
            "body": body,
            "stamp": headers.get("x-order-stamp"),
        }),
    }
'''

# The REQUEST interceptor rewrites the body and adds a header; when the body asks for another
# method, it also returns that method in its output.
_INTERCEPTOR_SOURCE = '''
import base64
import json


def handler(event, context):
    request = event["http"]["gatewayRequest"]
    doc = json.loads(base64.b64decode(request["body"]).decode("utf-8"))
    doc["methodSeen"] = request.get("httpMethod")
    transformed = {
        "headers": {"Content-Type": "application/json", "x-order-stamp": "stamped"},
        "body": base64.b64encode(json.dumps(doc).encode("utf-8")).decode("ascii"),
    }
    if "askMethod" in doc:
        transformed["httpMethod"] = doc["askMethod"]
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayRequest": transformed}}
'''


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REQUEST interceptor Lambda on an HTTP passthrough target sees the caller's method and can
    rewrite the body and headers the target gets, but an output naming a method is refused unsent.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    target_fn = ctx.unique_name("sim2real-xsvc-url-")[:64]
    hook_fn = ctx.unique_name("sim2real-xsvc-req-")[:64]
    target_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{target_fn}"
    hook_arn = f"arn:aws:lambda:{ctx.region}:{account}:function:{hook_fn}"
    target_role = _make_role(
        ctx, iam, "lambda.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": target_arn}, account,
    )
    hook_role = _make_role(ctx, iam, "lambda.amazonaws.com", None, account)
    gw_role = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        {"Effect": "Allow", "Action": ["lambda:InvokeFunction", "lambda:InvokeFunctionUrl"],
         "Resource": [target_arn, hook_arn]},
        account,
    )
    _make_function(ctx, awslambda, target_fn, target_role, _TARGET_SOURCE)
    _make_function(ctx, awslambda, hook_fn, hook_role, _INTERCEPTOR_SOURCE)
    function_url = awslambda.create_function_url_config(
        FunctionName=target_fn, AuthType="AWS_IAM"
    )["FunctionUrl"]
    ctx.on_cleanup(_remove(
        lambda: awslambda.delete_function_url_config(FunctionName=target_fn),
        "ResourceNotFoundException",
    ))

    gateway_id, gateway_url = _make_gateway(
        ctx, control, gw_role,
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": hook_arn}},
            "interceptionPoints": ["REQUEST"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
    )
    target_name = ctx.unique_name("sim2real-tgt-")[:40]
    _make_target(ctx, control, gateway_id, target_name, function_url.rstrip("/"))
    parsed = urlparse(gateway_url)
    url = f"{parsed.scheme}://{parsed.netloc}/{target_name}/orders"
    creds = _signing_credentials(agentcore)

    # Positive control: the rewritten body and header reach the target, by the caller's method.
    sent = {"order": "crate-" + ctx.unique_name("")[-8:], "quantity": 4}
    status, seen = _signed_post(ctx, url, creds, sent)
    assert status == 200, f"the passed-on request answered HTTP {status}: {seen!r}"
    assert seen["method"] == "POST" and seen["path"] == "/orders", (
        f"the target got {seen['method']!r} {seen['path']!r}, expected POST /orders"
    )
    assert json.loads(seen["body"]) == {**sent, "methodSeen": "POST"}, (
        f"the target got body {seen['body']!r}, expected the interceptor's rewrite of {sent!r}"
    )
    assert seen["stamp"] == "stamped", f"the target got x-order-stamp {seen['stamp']!r}"
    started = time.monotonic()
    _wait_for(lambda: _served(awslambda, target_arn), lambda refs: sent["order"] in refs,
              "the passed-on request's mark on the target", budget_s=_budget(ctx, 60))
    latency = time.monotonic() - started

    # The same rewrite with a method in it is refused, and nothing reaches the target.
    asked = {"order": "crate-" + ctx.unique_name("")[-8:], "quantity": 4, "askMethod": "PUT"}
    status, refused = _signed_post(ctx, url, creds, asked)
    assert (status, refused) == (
        400, {"success": False, "error": "Received invalid response from interceptor"}
    ), f"an interceptor output naming a method answered HTTP {status}: {refused!r}"
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while True:
        refs = _served(awslambda, target_arn)
        assert asked["order"] not in refs, f"the refused request reached the target; marks {sorted(refs)!r}"
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sent["order"] in refs, f"the passed-on request's mark vanished; marks {sorted(refs)!r}"


def _served(awslambda, fn_arn):
    """Orders the target recorded on its own tags."""
    found = awslambda.list_tags(Resource=fn_arn)["Tags"]
    return {k[len("served-"):] for k in found if k.startswith("served-")}


def _remove(undo, *gone_codes):
    """A teardown that treats only the listed codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _wait_for(read, done, what, *, budget_s=240.0):
    """Poll ``read`` until ``done`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)
        value = read()
    return value


def _make_role(ctx, iam, principal, statement, account):
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": principal},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_remove(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement is not None:
        iam.put_role_policy(
            RoleName=name, PolicyName="grant",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        )
        ctx.on_cleanup(_remove(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"
        ))
    return arn


def _make_function(ctx, awslambda, name, role_arn, source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    code = buf.getvalue()
    for attempt in range(10):
        try:
            awslambda.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="app.handler",
                Code={"ZipFile": code}, Timeout=15, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role can take a few seconds before Lambda may assume it.
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            if attempt == 9 or (ctx.time_left() or 60) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_remove(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"
    ))
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s != "Pending", f"function {name} leaving Pending", budget_s=_budget(ctx, 90),
    )
    assert state == "Active", f"function {name} settled in {state!r}, expected 'Active'"


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(10.0, min(want, left - 30.0))


def _make_gateway(ctx, control, role_arn, **extra):
    name = ctx.unique_name("sim2real-xsvc-gw-")[:48]
    made = control.create_gateway(
        name=name, roleArn=role_arn, authorizerType="AWS_IAM",
        tags={"sim2real": CHECK}, **extra,
    )
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(ctx, control, gateway_id))
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"), "gateway leaving CREATING",
        budget_s=_budget(ctx, 180),
    )
    assert status == "READY", f"gateway settled in {status!r}, expected 'READY'"
    assert not (bad := ctx.published_url_mismatch(made["gatewayUrl"])), bad
    return gateway_id, ctx.endpoint_url(made["gatewayUrl"])


def _make_target(ctx, control, gateway_id, target_name, endpoint):
    config = {"http": {"passthrough": {"endpoint": endpoint, "protocolType": "CUSTOM"}}}
    signer = {"credentialProviderType": "GATEWAY_IAM_ROLE",
              "credentialProvider": {"iamCredentialProvider": {"service": "lambda"}}}
    for attempt in range(10):
        try:
            made = control.create_gateway_target(
                gatewayIdentifier=gateway_id, name=target_name, targetConfiguration=config,
                credentialProviderConfigurations=[signer],
            )
            break
        except ClientError as exc:
            # The gateway re-checks that it can assume its new role; trust can lag briefly.
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in msg:
                raise
            if attempt == 9 or (ctx.time_left() or 60) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    target_id = made["targetId"]
    status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"), "target leaving CREATING",
        budget_s=_budget(ctx, 180),
    )
    assert status == "READY", f"gateway target settled in {status!r}, expected 'READY'"
    return target_id


def _gone_after(ctx, read, delete, what):
    """Delete once the resource is settled, then poll until reading it says not found."""
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 300) - 10)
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


def _delete_gateway(ctx, control, gateway_id):
    try:
        items = [
            t["targetId"]
            for page in control.get_paginator("list_gateway_targets").paginate(
                gatewayIdentifier=gateway_id
            )
            for t in page["items"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in items:
        _gone_after(
            ctx,
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {tid}",
        )
    _gone_after(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}",
    )


def _signing_credentials(client):
    """Frozen credentials of a ctx client, so the hand-signed calls use the check's principal."""
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


def _signed_post(ctx, url, creds, payload):
    """One SigV4-signed JSON POST to the gateway; returns the HTTP status and the parsed answer."""
    body = json.dumps(payload)
    signed = AWSRequest(method="POST", url=url, data=body,
                        headers={"Content-Type": "application/json", "Accept": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    resp = requests.post(url, data=body, headers=dict(signed.headers.items()),
                         verify=ctx.http_verify, timeout=60)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        raise AssertionError(f"the gateway answered HTTP {resp.status_code} with no JSON: {resp.text[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
