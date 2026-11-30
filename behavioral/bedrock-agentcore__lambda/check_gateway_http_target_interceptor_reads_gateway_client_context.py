"""gateway-http-target-interceptor-reads-gateway-client-context."""
from __future__ import annotations

import io
import json
import re
import time
import urllib.parse
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-http-target-interceptor-reads-gateway-client-context"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"

# The interceptor answers the request itself with what it was handed: the payload's top-level
# keys, the request line and body, and the gateway values from its invocation's client context.
_INTERCEPTOR = '''
import base64
import json


def handler(event, context):
    request = (event.get("http") or {}).get("gatewayRequest") or {}
    client = getattr(context, "client_context", None)
    custom = dict(getattr(client, "custom", None) or {})
    report = {
        "payloadKeys": sorted(k for k in event if k != "interceptorInputVersion"),
        "path": request.get("path"),
        "httpMethod": request.get("httpMethod"),
        "body": base64.b64decode(request.get("body") or "").decode("utf-8", "replace"),
        "contextKeys": sorted(custom),
        "gatewayArn": custom.get("GATEWAY_ARN"),
        "gatewayAccount": custom.get("GATEWAY_ACCOUNT_ID"),
        "requestIdPresent": bool(custom.get("REQUEST_ID")),
    }
    encoded = base64.b64encode(json.dumps(report).encode()).decode()
    reply = {"statusCode": 200, "contentType": "application/json", "body": encoded}
    return {"interceptorOutputVersion": "1.0", "http": {"transformedGatewayResponse": reply}}
'''

_BACKEND = '''
def handler(event, context):
    return {"statusCode": 200, "body": "backend"}
'''


_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_GATEWAY_ARN = re.compile(
    r"arn:aws(|-cn|-us-gov):bedrock-agentcore:[a-z0-9-]{1,20}:[0-9]{12}:gateway/([0-9a-z]-?){1,48}-[a-z0-9]{10}"
)
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")


def _gateway_ids(ctx, gateway, account):
    """Hold CreateGateway's id and ARN to their documented patterns, the ARN naming this gateway."""
    gid, arn = gateway["gatewayId"], gateway["gatewayArn"]
    assert _GATEWAY_ID.fullmatch(gid), f"gatewayId of {len(gid)} characters breaks the documented pattern"
    assert _GATEWAY_ARN.fullmatch(arn), f"gatewayArn of {len(arn)} characters breaks the documented pattern"
    assert arn.endswith(f":bedrock-agentcore:{ctx.region}:{account}:gateway/{gid}"), (
        "gatewayArn does not name the caller's Region, account and the returned gatewayId"
    )


def _target_ids(target, gateway):
    """Hold CreateGatewayTarget's targetId to its pattern and its gatewayArn to the parent gateway."""
    tid = target["targetId"]
    assert _TARGET_ID.fullmatch(tid), f"targetId of {len(tid)} characters breaks the documented pattern"
    assert target["gatewayArn"] == gateway["gatewayArn"], (
        "CreateGatewayTarget returned a gatewayArn other than the gateway it was created on"
    )


def _wait(ctx, probe, done, *, budget_s, pause_s, what):
    """Poll ``probe`` until ``done``; the budget never exceeds what the runner leaves."""
    left = ctx.time_left()
    limit = budget_s if left is None else max(5.0, min(budget_s, left - 20.0))
    deadline = time.monotonic() + limit
    seen = probe()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {limit:.0f}s")
        time.sleep(pause_s)
        seen = probe()
    return seen


def _gone(undo, *missing):
    """A teardown that raises on any failure but the resource's own not-found codes."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _role(ctx, iam, principal, statements, account):
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if principal.startswith("bedrock-agentcore"):
        trust["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="inline",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(
            _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
        )
    return arn


def _function(ctx, lam, name, role_arn, source):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    code = archive.getvalue()

    def attempt():
        try:
            return lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Role=role_arn, Handler="main.handler",
                Code={"ZipFile": code}, Timeout=15, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            # A new execution role is refused until IAM propagates it.
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    created = _wait(ctx, attempt, lambda r: r is not None, budget_s=90, pause_s=2,
                    what=f"CreateFunction {name} accepting its new role")
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return created["FunctionArn"]


def _assumable(ctx, what, call):
    """Retry ``call`` only while the gateway role's new trust or inline policy propagates."""

    def attempt():
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            pending = "AssumeRole" in err["Message"] or "lacks permission" in err["Message"]
            if err["Code"] == "ValidationException" and pending:
                return None
            raise

    return _wait(ctx, attempt, lambda r: r is not None, budget_s=120, pause_s=2,
                 what=f"{what} accepting the gateway role")


def _settle(ctx, read, what):
    status = _wait(
        ctx, lambda: read()["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        budget_s=240, pause_s=2, what=what,
    )
    assert status == "READY", f"{what} ended {status!r}: {read().get('statusReasons')!r}"


def _drop_gateway(ctx, control, gateway_id):
    """Delete each target, then the gateway, waiting for every delete to finish."""

    def missing(read):
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    try:
        pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        target_ids = [t["targetId"] for page in pages for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in target_ids:
        read_target = lambda tid=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)
        _gone(lambda tid=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
              "ResourceNotFoundException")()
        _wait(ctx, lambda r=read_target: missing(r), bool, budget_s=120, pause_s=2,
              what=f"gateway target {tid} deleted")
    _gone(lambda: control.delete_gateway(gatewayIdentifier=gateway_id), "ResourceNotFoundException")()
    _wait(ctx, lambda: missing(lambda: control.get_gateway(gatewayIdentifier=gateway_id)), bool,
          budget_s=120, pause_s=2, what=f"gateway {gateway_id} deleted")


def _post(ctx, url, creds, payload):
    """POST a SigV4-signed body to a gateway path and return the status and decoded body."""
    request = AWSRequest(method="POST", url=url, data=payload, headers={"content-type": "application/json"})
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    dial, extra = ctx.endpoint_route(url)
    trust = ctx.http_verify
    pool = urllib3.PoolManager(ca_certs=trust) if isinstance(trust, str) else urllib3.PoolManager(
        cert_reqs="CERT_REQUIRED" if trust else "CERT_NONE"
    )
    reply = pool.request(
        "POST", dial, body=payload, headers={**dict(request.headers.items()), **extra}, retries=False
    )
    return reply.status, reply.data.decode("utf-8", "replace")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """For an HTTP passthrough target, the gateway invokes its REQUEST interceptor Lambda with an
    http payload and a client context carrying the gateway's ARN, account id and a request id.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [], account)
    hook_arn = _function(ctx, lam, ctx.unique_name("sim2real-xsvc-hook-"), fn_role, _INTERCEPTOR)
    backend_name = ctx.unique_name("sim2real-xsvc-back-")
    backend_arn = _function(ctx, lam, backend_name, fn_role, _BACKEND)
    backend_url = lam.create_function_url_config(FunctionName=backend_name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(_gone(lambda: lam.delete_function_url_config(FunctionName=backend_name),
                         "ResourceNotFoundException"))
    gw_role = _role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": hook_arn},
            {"Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": backend_arn},
        ],
        account,
    )

    # A gateway without protocolType serves HTTP targets.
    gateway = _assumable(ctx, "CreateGateway", lambda: control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"),
        roleArn=gw_role,
        authorizerType="AWS_IAM",
        exceptionLevel="DEBUG",
        interceptorConfigurations=[
            {"interceptor": {"lambda": {"arn": hook_arn}}, "interceptionPoints": ["REQUEST"]}
        ],
        tags={"sim2real": CHECK},
    ))
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ctx, control, gateway_id))
    _gateway_ids(ctx, gateway, account)
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), f"gateway {gateway_id}")
    published = gateway["gatewayUrl"]
    assert not (bad := ctx.published_url_mismatch(published)), bad

    target_name = ctx.unique_name("sim2real-xsvc-tgt-")
    target = _assumable(ctx, "CreateGatewayTarget", lambda: control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={"http": {"passthrough": {"endpoint": backend_url, "protocolType": "CUSTOM"}}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {"service": "lambda", "region": ctx.region}},
        }],
    ))
    _target_ids(target, gateway)
    _settle(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target["targetId"]),
        f"gateway target {target_name}",
    )

    creds = ctx.client("bedrock-agentcore")._request_signer._credentials.get_frozen_credentials()
    parts = urllib.parse.urlsplit(published)
    url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, f"/{target_name}/invocations", "", ""))
    sent = json.dumps({"probe": ctx.unique_name("probe-")})

    def settled(answer):
        # The gateway role's new invoke permission may not be effective yet.
        status, text = answer
        return not (status == 400 and "Access denied while invoking" in text)

    status, text = _wait(ctx, lambda: _post(ctx, url, creds, sent.encode()), settled, budget_s=90,
                         pause_s=2, what="the gateway role's permission to invoke the interceptor")
    assert status == 200, f"POST to the HTTP target answered HTTP {status}: {text[:300]!r}"
    report = json.loads(text)

    assert report.get("payloadKeys") == ["http"], (
        f"the interceptor payload for an HTTP target had keys {report.get('payloadKeys')!r}, expected ['http']"
    )
    assert report.get("path") == f"/{target_name}/invocations", (
        f"the interceptor saw path {report.get('path')!r}, expected the target path the caller used"
    )
    assert report.get("httpMethod") == "POST", f"the interceptor saw method {report.get('httpMethod')!r}"
    assert report.get("body") == sent, (
        f"the interceptor's base64 body decoded to {report.get('body')!r}, expected {sent!r}"
    )
    keys = set(report.get("contextKeys") or [])
    assert {"GATEWAY_ARN", "GATEWAY_ACCOUNT_ID", "REQUEST_ID"} <= keys, (
        f"the interceptor's client context carried {sorted(keys)!r}, missing a gateway value"
    )
    assert report.get("gatewayArn") == gateway["gatewayArn"], (
        "the client context's GATEWAY_ARN does not name the gateway the request went through: "
        f"{_masked(report.get('gatewayArn'))!r}"
    )
    assert report.get("gatewayAccount") == account, (
        "the client context's GATEWAY_ACCOUNT_ID does not match the caller's account: "
        f"{_masked(report.get('gatewayAccount'))!r}"
    )
    assert report.get("requestIdPresent") is True, "the client context's REQUEST_ID was empty"


def _masked(value):
    """Return ``value`` with any 12-digit account id replaced, so a failure names what was seen."""
    return value if value is None else re.sub(r"\d{12}", "<account-id>", str(value))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
