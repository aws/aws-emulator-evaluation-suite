"""response-interceptor-payload-filter-nulls-response-body."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile
from urllib.parse import urlsplit

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-interceptor-payload-filter-nulls-response-body"
GROUP = "gateway-interceptor"
SERVICES = ["bedrock-agentcore", "lambda"]

# The backend behind the function URL answers with a JSON body naming the marker it was sent.
_BACKEND = '''
import base64
import json


def answer(event, context):
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    sent = json.loads(raw or "{}")
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"echo": sent.get("marker"), "from": "backend"}),
    }
'''

# The response interceptor answers 203 with no body when its input carried none, so the gateway
# keeps the target's body; given a body, it answers with a body quoting the one it received.
_INTERCEPTOR = '''
import base64
import json


def intercept(event, context):
    response = (event.get("http") or {}).get("gatewayResponse") or {}
    body = response.get("body")
    if body is None:
        out = {"statusCode": 203, "body": None}
    else:
        quoted = json.dumps({"interceptorSaw": base64.b64decode(body).decode()})
        out = {"statusCode": 200, "body": base64.b64encode(quoted.encode()).decode()}
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": out}}
'''


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _left(ctx):
    left = ctx.time_left()
    return 600.0 if left is None else left


def _wait_for(ctx, read, done, *, what, cap_s, every_s=2.0):
    """Poll ``read`` until ``done`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + max(10.0, min(cap_s, _left(ctx) - 60.0))
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached; last value {value!r}")
        time.sleep(every_s)
        value = read()
    return value


def _reap_log_group(logs, name, *, budget_s=120.0):
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _gone(ctx, status, delete, what):
    """Delete once out of a transitional state, then wait until the resource is not found."""
    deadline = time.monotonic() + max(30.0, min(300.0, _left(ctx) - 10.0))
    sent = False
    while True:
        try:
            state = status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and state not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} still present (status {state!r})")
        time.sleep(2)


def _make_role(ctx, iam, prefix, service, statements, condition=None):
    trust = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if condition:
        trust["Condition"] = condition
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="grant",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity")
        )
    return arn


def _make_function(ctx, awslambda, logs, role_arn, prefix, module, source, handler):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{module}.py", source)
    name = ctx.unique_name(prefix)[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler=f"{module}.{handler}",
                Code={"ZipFile": buf.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A just-created execution role may not be assumable yet.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException":
                return None
            raise

    created = _wait_for(ctx, create, lambda r: r is not None, what="CreateFunction", cap_s=90, every_s=5)
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    state = _wait_for(
        ctx,
        lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"),
        what=f"function {prefix} state",
        cap_s=90,
    )
    assert state == "Active", f"function {prefix} settled in {state!r}, expected 'Active'"
    return name, created["FunctionArn"]


def _post(ctx, url, creds, payload):
    data = json.dumps(payload).encode()
    req = AWSRequest(method="POST", url=url, data=data, headers={"content-type": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    target_url, route = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", target_url, body=data, headers={**dict(req.headers.items()), **route}, retries=False
    )
    return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.data.decode("utf-8", "replace")


def _interceptor(fn_arn, filtered):
    config = {"passRequestHeaders": False}
    if filtered:
        config["payloadFilter"] = {"exclude": [{"field": "RESPONSE_BODY"}]}
    return [
        {
            "interceptor": {"lambda": {"arn": fn_arn}},
            "interceptionPoints": ["RESPONSE"],
            "inputConfiguration": config,
        }
    ]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With payloadFilter excluding RESPONSE_BODY, a Gateway response interceptor on an HTTP
    passthrough target receives a null body and, returning a null body, leaves the target's own
    body to the caller; without the filter the same interceptor receives the target's body.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_role = _make_role(ctx, iam, "sim2real-xsvc-icfn-", "lambda.amazonaws.com", [])
    backend_name, backend_arn = _make_function(
        ctx, awslambda, logs, fn_role, "sim2real-xsvc-backend-", "backend", _BACKEND, "answer"
    )
    url_cfg = awslambda.create_function_url_config(FunctionName=backend_name, AuthType="AWS_IAM")
    ctx.on_cleanup(
        _teardown(
            lambda: awslambda.delete_function_url_config(FunctionName=backend_name),
            "ResourceNotFoundException",
        )
    )
    _, hook_arn = _make_function(
        ctx, awslambda, logs, fn_role, "sim2real-xsvc-icept-", "hook", _INTERCEPTOR, "intercept"
    )

    gw_role = _make_role(
        ctx,
        iam,
        "sim2real-xsvc-icgw-",
        "bedrock-agentcore.amazonaws.com",
        [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": [hook_arn, backend_arn]},
            {"Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": backend_arn},
        ],
        {"StringEquals": {"aws:SourceAccount": account}},
    )
    gw_name = ctx.unique_name("sim2real-ic-")[:48]
    gw = control.create_gateway(
        name=gw_name,
        roleArn=gw_role,
        authorizerType="AWS_IAM",
        exceptionLevel="DEBUG",
        interceptorConfigurations=_interceptor(hook_arn, True),
        tags={"sim2real": CHECK},
    )
    gw_id = gw["gatewayId"]
    ctx.on_cleanup(
        lambda: _gone(
            ctx,
            lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
            lambda: control.delete_gateway(gatewayIdentifier=gw_id),
            "gateway",
        )
    )
    status = _wait_for(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        what="gateway status",
        cap_s=240,
    )
    assert status == "READY", f"gateway settled in {status!r}, expected 'READY'"

    target_name = "be" + uuid.uuid4().hex[:10]

    def create_target():
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gw_id,
                name=target_name,
                targetConfiguration={
                    "http": {"passthrough": {"endpoint": url_cfg["FunctionUrl"], "protocolType": "CUSTOM"}}
                },
                credentialProviderConfigurations=[
                    {
                        "credentialProviderType": "GATEWAY_IAM_ROLE",
                        "credentialProvider": {"iamCredentialProvider": {"service": "lambda", "region": ctx.region}},
                    }
                ],
            )
        except ClientError as exc:
            # The gateway role's fresh trust policy may not be assumable yet.
            if exc.response["Error"]["Code"] == "ValidationException" and "AssumeRole" in str(exc):
                return None
            raise

    target = _wait_for(ctx, create_target, lambda r: r is not None, what="CreateGatewayTarget", cap_s=120, every_s=5)
    target_id = target["targetId"]
    ctx.on_cleanup(
        lambda: _gone(
            ctx,
            lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id)["status"],
            lambda: control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=target_id),
            "gateway target",
        )
    )
    t_status = _wait_for(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        what="target status",
        cap_s=240,
    )
    assert t_status == "READY", f"target settled in {t_status!r}, expected 'READY'"

    creds = data._request_signer._credentials.get_frozen_credentials()
    parts = urlsplit(gw["gatewayUrl"])
    url = f"{parts.scheme}://{parts.netloc}/{target_name}/"

    marker = "filtered-" + uuid.uuid4().hex[:8]
    def first_call():
        got = _post(ctx, url, creds, {"marker": marker})
        # The gateway role's new inline grant may not be in effect for the first calls.
        return None if got[0] == 400 and "Access denied while invoking Lambda" in got[2] else got

    code, _hdrs, body = _wait_for(ctx, first_call, lambda r: r is not None, what="gateway role grant", cap_s=90, every_s=5)
    assert code == 203, (
        f"with RESPONSE_BODY excluded the call answered HTTP {code}, expected the 203 the interceptor "
        f"returns only for a null body: {body[:300]!r}"
    )
    assert json.loads(body) == {"echo": marker, "from": "backend"}, (
        f"the caller received {body[:300]!r}, expected the backend's own body for marker {marker!r}"
    )

    control.update_gateway(
        gatewayIdentifier=gw_id,
        name=gw_name,
        roleArn=gw_role,
        authorizerType="AWS_IAM",
        exceptionLevel="DEBUG",
        interceptorConfigurations=_interceptor(hook_arn, False),
    )
    status = _wait_for(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
        lambda s: s in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL"),
        what="gateway status after update",
        cap_s=240,
    )
    assert status == "READY", f"gateway settled in {status!r} after the update, expected 'READY'"
    read_back = control.get_gateway(gatewayIdentifier=gw_id)["interceptorConfigurations"]
    assert "payloadFilter" not in read_back[0]["inputConfiguration"], (
        f"the updated gateway still holds a payload filter: {read_back[0]['inputConfiguration']!r}"
    )

    marker = "unfiltered-" + uuid.uuid4().hex[:8]

    def unfiltered():
        got = _post(ctx, url, creds, {"marker": marker})
        return None if got[0] == 203 else got

    # The update reaches the data plane asynchronously; poll until a call no longer shows the filter.
    code, _headers, body = _wait_for(
        ctx, unfiltered, lambda r: r is not None, what="unfiltered interceptor input", cap_s=120, every_s=5
    )
    assert code == 200, f"the unfiltered passthrough call answered HTTP {code}: {body[:300]!r}"
    quoted = json.loads(body)
    assert list(quoted) == ["interceptorSaw"], f"the caller received {body[:300]!r}, expected the interceptor's body"
    assert json.loads(quoted["interceptorSaw"]) == {"echo": marker, "from": "backend"}, (
        f"without the filter the interceptor received body {quoted['interceptorSaw']!r}, expected the "
        f"backend's body for marker {marker!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
