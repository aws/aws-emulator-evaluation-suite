"""gateway-http-target-response-interceptor-receives-buffered-target-response."""

from __future__ import annotations

import io
import json
import time
import zipfile
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-http-target-response-interceptor-receives-buffered-target-response"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_STAGE = "live"
_TARGET = "orders"

# The RESPONSE interceptor decodes the buffered target body and returns a new body that
# carries what it was handed, so the caller sees exactly what the gateway passed to it.
_INTERCEPTOR = """
import base64, json

def handler(event, context):
    http = event.get("http") or {}
    answer = http.get("gatewayResponse")
    if answer is None:
        return {"interceptorOutputVersion": "1.0", "http": {}}
    raw = answer.get("body")
    decoded = base64.b64decode(raw).decode("utf-8") if raw is not None else None
    seen = {
        "point": "RESPONSE",
        "targetStatus": answer.get("statusCode"),
        "streaming": answer.get("isStreamingResponse"),
        "targetBody": json.loads(decoded) if decoded else None,
        "requestMethod": (http.get("gatewayRequest") or {}).get("httpMethod"),
    }
    body = base64.b64encode(json.dumps(seen).encode("utf-8")).decode("ascii")
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
        "statusCode": 200, "contentType": "application/json", "body": body}}}
"""


def _left(ctx, floor_s: float, cap_s: float) -> float:
    """A wait budget under the runner's remaining time, never below ``floor_s``."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 60))


def _gone(undo, *missing: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _settle(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _wait_deleted(delete, read, missing: str, budget_s: float) -> None:
    """Delete, then poll ``read`` until it answers ``missing``; raise if it never does."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return
        raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"resource still readable {budget_s:.0f}s after its delete")


def _mock_order_api(ctx, apigw, payload: dict) -> str:
    """A REST API whose IAM-authorized POST /order answers ``payload`` from a MOCK integration."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-gwi"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_gone(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="order")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                     authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps(payload)})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return api_id


def _role(ctx, iam, principal: str, inline: dict | None) -> str:
    """A role ``principal`` may assume, carrying ``inline`` as its only permissions."""
    name = ctx.unique_name("sim2real-xsvc-gwi-role")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    if principal == "lambda.amazonaws.com":
        trust["Statement"][0].pop("Condition")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="gateway-access",
                            PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name,
                                                            PolicyName="gateway-access"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn: str) -> str:
    """The interceptor function, created once its fresh execution role can be assumed."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _INTERCEPTOR)
    name = ctx.unique_name("sim2real-xsvc-gwi-fn")[:64]
    deadline = time.monotonic() + _left(ctx, 30, 120)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _credentials(ctx) -> Credentials:
    """The run's own signing keys, taken from the environment ctx hands its tools."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's tool environment carries no signing keys"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _decoded(answer: requests.Response, expected: dict):
    """The decoded body; a non-JSON answer fails naming the rewrite that was expected."""
    try:
        return json.loads(answer.text)
    except ValueError:
        raise AssertionError(
            f"the gateway answered HTTP {answer.status_code} with a non-JSON body "
            f"{answer.text[:300]!r}, expected the interceptor's rewrite {expected!r}"
        ) from None


def _post(ctx, url: str, creds: Credentials, payload: dict) -> requests.Response:
    """One SigV4-signed POST to a gateway path."""
    body = json.dumps(payload)
    signed = AWSRequest(method="POST", url=url, data=body,
                        headers={"content-type": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(signed)
    dial, extra = ctx.endpoint_route(url)
    return requests.post(dial, data=body, headers={**dict(signed.headers.items()), **extra},
                         verify=ctx.http_verify, timeout=60)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A RESPONSE interceptor on an HTTP passthrough target is handed the target's whole response,
    buffered and base64-encoded, and the body it returns is what the gateway answers the caller.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")

    token = ctx.unique_name("order")
    target_body = {"order": token, "lines": [1, 2, 3], "state": "accepted"}
    api_id = _mock_order_api(ctx, apigw, target_body)

    fn_arn = _function(ctx, lam, _role(ctx, iam, "lambda.amazonaws.com", None))
    gateway_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "execute-api:Invoke",
             "Resource": f"arn:{fn_arn.split(':')[1]}:execute-api:{ctx.region}:{ctx.account}"
                         f":{api_id}/*/POST/order"},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        ],
    })

    gw_name = ctx.unique_name("sim2real-xsvc-gwi").replace("_", "-")[:48].rstrip("-")
    deadline = time.monotonic() + _left(ctx, 30, 120)
    for attempt in range(10):
        try:
            gateway = control.create_gateway(
                name=gw_name, roleArn=gateway_role, authorizerType="AWS_IAM",
                interceptorConfigurations=[{
                    "interceptor": {"lambda": {"arn": fn_arn}},
                    "interceptionPoints": ["RESPONSE"],
                    "inputConfiguration": {"passRequestHeaders": False},
                }],
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "ValidationException"
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _wait_deleted(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        "ResourceNotFoundException", _left(ctx, 20, 180)))
    status = _settle(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                     lambda s: s not in ("CREATING", "UPDATING"),
                     budget_s=_left(ctx, 30, 300), what="gateway")
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"

    target = control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=_TARGET,
        targetConfiguration={"http": {"passthrough": {
            "endpoint": ctx.api_url(api_id, _STAGE),
            "protocolType": "CUSTOM",
        }}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {
                "service": "execute-api", "region": ctx.region}},
        }],
    )
    target_id = target["targetId"]
    ctx.on_cleanup(lambda: _wait_deleted(
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        "ResourceNotFoundException", _left(ctx, 20, 120)))
    settled = _settle(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget_s=_left(ctx, 30, 300), what="gateway target")
    assert settled["status"] == "READY", (
        f"target settled at {settled['status']!r}, expected 'READY': "
        f"{settled.get('statusReasons')!r}"
    )

    published = urlparse(gateway["gatewayUrl"])
    url = f"{published.scheme}://{published.netloc}/{_TARGET}/order"
    creds = _credentials(ctx)
    expected = {"point": "RESPONSE", "targetStatus": 200, "streaming": False,
                "targetBody": target_body, "requestMethod": "POST"}
    deadline = time.monotonic() + _left(ctx, 30, 180)
    answer = None
    for attempt in range(10):
        answer = _post(ctx, url, creds, {"lookup": token})
        if answer.status_code == 200 and answer.text.strip().startswith("{"):
            if json.loads(answer.text).get("point") == "RESPONSE":
                break
        if time.monotonic() > deadline:
            break
        # the gateway role's grants propagate after the gateway reports READY
        time.sleep(min(2 ** attempt, 15))
    assert answer is not None and answer.status_code == 200, (
        f"POST through the gateway answered {answer.status_code if answer is not None else None!r}, "
        f"expected 200: {answer.text[:300] if answer is not None else ''!r}"
    )
    got = _decoded(answer, expected)
    assert got == expected, (
        f"the gateway answered {got!r}, expected the interceptor's rewrite of the buffered "
        f"target response {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
