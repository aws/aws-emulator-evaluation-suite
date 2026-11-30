"""gateway-http-target-request-interceptor-refusal-short-circuits-target-rejected."""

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

CHECK = "gateway-http-target-request-interceptor-refusal-short-circuits-target-rejected"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_STAGE = "live"
_TARGET = "orders"

# One function at both points: at REQUEST it answers 403 itself for a body asking to be held,
# and at RESPONSE it wraps whatever response it is handed with the status it saw.
_INTERCEPTOR = """
import base64, json

def _b64(doc):
    return base64.b64encode(json.dumps(doc).encode("utf-8")).decode("ascii")

def handler(event, context):
    http = event.get("http") or {}
    answer = http.get("gatewayResponse")
    if answer is None:
        raw = (http.get("gatewayRequest") or {}).get("body")
        sent = json.loads(base64.b64decode(raw).decode("utf-8")) if raw else {}
        if sent.get("hold") is True:
            return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
                "statusCode": 403, "contentType": "application/json",
                "body": _b64({"refused": sent.get("lookup")})}}}
        return {"interceptorOutputVersion": "1.0", "http": {}}
    raw = answer.get("body")
    inner = json.loads(base64.b64decode(raw).decode("utf-8")) if raw else None
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": {
        "statusCode": answer.get("statusCode"), "contentType": "application/json",
        "body": _b64({"responseSaw": answer.get("statusCode"), "inner": inner})}}}
"""

# The HTTP target's backend: each request it serves is tagged onto its own function under the
# call name the caller sent, so which calls reached the target is readable through Lambda.
_TARGET_FN = """
import json, os
import boto3

def handler(event, context):
    sent = json.loads(event.get("body") or "{}")
    boto3.client("lambda").tag_resource(Resource=context.invoked_function_arn,
                                        Tags={"served-" + sent["call"]: "1"})
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": os.environ["ANSWER"]}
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


def _order_api(ctx, apigw, lam, partition: str, target_arn: str) -> str:
    """A REST API whose IAM-authorized POST /order is proxied to the target function."""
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
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=(f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
             f"{target_arn}/invocations"),
    )
    lam.add_permission(
        FunctionName=target_arn, StatementId="rest-api-order", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/POST/order",
    )
    ctx.on_cleanup(_gone(lambda: lam.remove_permission(FunctionName=target_arn,
                                                       StatementId="rest-api-order"),
                         "ResourceNotFoundException"))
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


def _function(ctx, lam, role_arn: str, name: str, source: str, env: dict | None = None) -> str:
    """A function from ``source``, created once its fresh execution role can be assumed."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    deadline = time.monotonic() + _left(ctx, 30, 120)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
                Environment={"Variables": env or {}},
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


def _maybe_json(text: str):
    """The decoded body, or None when it is not JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return None


def _body(answer: requests.Response, expected) -> object:
    """The decoded body; a non-JSON answer fails naming what was expected instead."""
    got = _maybe_json(answer.text)
    assert got is not None, (
        f"the gateway answered HTTP {answer.status_code} with a non-JSON body "
        f"{answer.text[:300]!r}, expected {expected!r}"
    )
    return got


def _served(lam, fn_arn: str) -> set[str]:
    """The call names the target function tagged onto itself."""
    return {k for k in lam.list_tags(Resource=fn_arn)["Tags"] if k.startswith("served-")}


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
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REQUEST interceptor that answers 403 itself refuses the call before the HTTP target is
    reached, and the RESPONSE interceptor is still handed that 403 rather than a target response;
    the target serves the unrefused calls on either side of it and never the refused one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-http-passthrough.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")

    token = ctx.unique_name("order")
    target_body = {"order": token, "lines": [1, 2, 3], "state": "accepted"}
    target_name = ctx.unique_name("sim2real-xsvc-gwi-tgt")[:64]
    target_role = _role(ctx, iam, "lambda.amazonaws.com", None)
    partition = target_role.split(":")[1]
    iam.put_role_policy(RoleName=target_role.rsplit("/", 1)[-1], PolicyName="record-calls",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "lambda:TagResource",
                            "Resource": (f"arn:{partition}:lambda:{ctx.region}:{ctx.account}"
                                         f":function:{target_name}")}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=target_role.rsplit("/", 1)[-1],
                                                        PolicyName="record-calls"),
                         "NoSuchEntity"))
    target_fn = _function(ctx, lam, target_role, target_name, _TARGET_FN,
                          {"ANSWER": json.dumps(target_body)})
    api_id = _order_api(ctx, apigw, lam, partition, target_fn)

    fn_arn = _function(ctx, lam, _role(ctx, iam, "lambda.amazonaws.com", None),
                       ctx.unique_name("sim2real-xsvc-gwi-fn")[:64], _INTERCEPTOR)
    gateway_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "execute-api:Invoke",
             "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}"
                         "/*/POST/order"},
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
                    "interceptionPoints": ["REQUEST", "RESPONSE"],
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

    passed = {"responseSaw": 200, "inner": target_body}
    deadline = time.monotonic() + _left(ctx, 30, 180)
    control_answer = None
    for attempt in range(10):
        control_answer = _post(ctx, url, creds, {"lookup": token, "hold": False, "call": "before"})
        if control_answer.status_code == 200 and _maybe_json(control_answer.text) == passed:
            break
        if time.monotonic() > deadline:
            break
        # the roles' grants propagate after the gateway reports READY
        time.sleep(min(2 ** attempt, 15))
    assert control_answer is not None and control_answer.status_code == 200, (
        f"the unheld POST answered {control_answer.status_code if control_answer is not None else None!r}"
        f", expected 200: {control_answer.text[:300] if control_answer is not None else ''!r}"
    )
    assert _body(control_answer, passed) == passed, (
        f"the unheld POST answered {control_answer.text[:300]!r}, expected the target's body "
        f"wrapped by the RESPONSE interceptor {passed!r}"
    )

    held = {"responseSaw": 403, "inner": {"refused": token}}
    refused = _post(ctx, url, creds, {"lookup": token, "hold": True, "call": "held"})
    assert refused.status_code == 403, (
        f"the held POST answered HTTP {refused.status_code}, expected the interceptor's 403: "
        f"{refused.text[:300]!r}"
    )
    assert _body(refused, held) == held, (
        f"the held POST answered {refused.text[:300]!r}, expected the REQUEST interceptor's own "
        f"refusal as the RESPONSE interceptor saw it, with no target body: {held!r}"
    )

    again = _post(ctx, url, creds, {"lookup": token, "hold": False, "call": "after"})
    assert (again.status_code, _body(again, passed)) == (200, passed), (
        f"after the refusal the unheld POST answered {again.status_code} {again.text[:300]!r}, "
        f"expected 200 {passed!r}"
    )

    # The target tags each call before it answers, so the later call's tag bounds the held one.
    served = _settle(lambda: _served(lam, target_fn), lambda keys: "served-after" in keys,
                     budget_s=_left(ctx, 20, 60), what="the target's record of the later call")
    assert served == {"served-before", "served-after"}, (
        f"the target recorded serving {sorted(served)!r}, expected only the two unheld calls "
        "['served-after', 'served-before'] and never the refused one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
