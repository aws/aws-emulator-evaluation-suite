"""gateway-request-interceptor-input-carries-no-gateway-response."""

from __future__ import annotations

import io
import json
import time
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-interceptor-input-carries-no-gateway-response"
GROUP = "interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MCP_VERSION = "2025-03-26"
_TOOL = "echoArgs"

# One source for both interceptors: PHASE selects which report the function writes. Each report
# states only what that invocation's own input event held.
_INTERCEPTOR_SOURCE = """
import json
import os


def _envelope(mcp):
    req = mcp.get("gatewayRequest") or {}
    return {
        "hasRequest": isinstance(mcp.get("gatewayRequest"), dict),
        "hasResponse": mcp.get("gatewayResponse") is not None,
        "requestKeys": sorted(req.keys()),
        "method": (req.get("body") or {}).get("method"),
    }


def handler(event, context):
    mcp = event.get("mcp") or {}
    req = mcp.get("gatewayRequest") or {}
    body = req.get("body") or {}
    phase = os.environ["PHASE"]
    if phase == "REQUEST":
        if body.get("method") == "tools/call":
            params = dict(body.get("params") or {})
            args = dict(params.get("arguments") or {})
            args["requestInterceptorSaw"] = _envelope(mcp)
            params["arguments"] = args
            body = dict(body, params=params)
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayRequest": {"body": body}}}
    resp = mcp.get("gatewayResponse") or {}
    rbody = resp.get("body")
    if body.get("method") == "tools/call" and isinstance(rbody, dict) and "result" in rbody:
        report = _envelope(mcp)
        report["responseStatus"] = resp.get("statusCode")
        report["responseBody"] = json.dumps(rbody, sort_keys=True)
        result = dict(rbody["result"])
        result["content"] = list(result.get("content") or []) + [
            {"type": "text", "text": json.dumps({"responseInterceptorSaw": report})}
        ]
        rbody = dict(rbody, result=result)
    return {"interceptorOutputVersion": "1.0",
            "mcp": {"transformedGatewayResponse": {"statusCode": resp.get("statusCode", 200),
                                                   "body": rbody}}}
"""

_ECHO_SOURCE = """
def handler(event, context):
    return {"received": event}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A gateway's REQUEST interceptor gets the request but no gatewayResponse, and its rewrite
    reaches the Lambda target; the RESPONSE interceptor gets that target's reply as gatewayResponse.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]
    stem = ctx.unique_name("sim2real-xsvc-icpt-")

    exec_role = _make_role(ctx, iam, f"{stem}-fn", "lambda.amazonaws.com", None, account)
    echo_arn = _make_function(ctx, awslambda, f"{stem}-echo", exec_role, _ECHO_SOURCE, {})
    req_arn = _make_function(
        ctx, awslambda, f"{stem}-req", exec_role, _INTERCEPTOR_SOURCE, {"PHASE": "REQUEST"}
    )
    resp_arn = _make_function(
        ctx, awslambda, f"{stem}-resp", exec_role, _INTERCEPTOR_SOURCE, {"PHASE": "RESPONSE"}
    )
    gw_role = _make_role(
        ctx,
        iam,
        f"{stem}-gw",
        "bedrock-agentcore.amazonaws.com",
        {
            "Effect": "Allow",
            "Action": "lambda:InvokeFunction",
            "Resource": [echo_arn, req_arn, resp_arn],
        },
        account,
    )

    gateway = control.create_gateway(
        name=stem,
        roleArn=gw_role,
        authorizerType="AWS_IAM",
        interceptorConfigurations=[
            {
                "interceptor": {"lambda": {"arn": req_arn}},
                "interceptionPoints": ["REQUEST"],
                "inputConfiguration": {"passRequestHeaders": True},
            },
            {
                "interceptor": {"lambda": {"arn": resp_arn}},
                "interceptionPoints": ["RESPONSE"],
                "inputConfiguration": {"passRequestHeaders": False},
            },
        ],
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _delete_gateway(control, gid))
    gateway_url = gateway.get("gatewayUrl")
    assert gateway_url, f"CreateGateway answered without a gatewayUrl: {sorted(gateway)!r}"
    _await_status(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        "READY",
        ("FAILED", "UPDATE_UNSUCCESSFUL"),
        f"gateway {gateway_id}",
    )
    target_name = _create_target(ctx, control, gateway_id, f"{stem}-tgt", echo_arn)

    endpoint = ctx.endpoint_url(gateway_url.rstrip("/") + "/mcp")
    creds = agentcore._request_signer._credentials.get_frozen_credentials()
    tool = f"{target_name}___{_TOOL}"
    nonce = ctx.unique_name("n")
    reply = _mcp_call(
        ctx, endpoint, creds, "tools/call", {"name": tool, "arguments": {"nonce": nonce}}
    )
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply.get('error')!r}"
    content = reply["result"].get("content") or []
    texts = [c.get("text", "") for c in content if c.get("type") == "text"]

    echoed = [
        t
        for t in texts
        if nonce in t and "requestInterceptorSaw" in t and "responseInterceptorSaw" not in t
    ]
    assert len(echoed) == 1, (
        f"expected one content item echoing the target's arguments with the nonce and the "
        f"REQUEST interceptor's report; got content {texts!r}"
    )
    received = _find_key(json.loads(echoed[0]), "received")
    assert received.get("nonce") == nonce, (
        f"the target received arguments {received!r}, expected nonce {nonce!r}"
    )
    saw_req = received["requestInterceptorSaw"]
    assert saw_req["hasResponse"] is False, (
        f"the REQUEST interceptor's input carried a gatewayResponse before any target ran: "
        f"{saw_req!r}"
    )
    assert saw_req["hasRequest"] is True, (
        f"the REQUEST interceptor's input had no gatewayRequest object: {saw_req!r}"
    )
    assert saw_req["method"] == "tools/call", (
        f"the REQUEST interceptor saw method {saw_req['method']!r}, expected 'tools/call'"
    )
    assert "headers" in saw_req["requestKeys"], (
        f"passRequestHeaders=true, yet the REQUEST interceptor's gatewayRequest had keys "
        f"{saw_req['requestKeys']!r}"
    )

    reports = [t for t in texts if "responseInterceptorSaw" in t]
    assert len(reports) == 1, (
        f"expected one content item added by the RESPONSE interceptor; got content {texts!r}"
    )
    saw_resp = json.loads(reports[0])["responseInterceptorSaw"]
    assert saw_resp["hasResponse"] is True and saw_resp["hasRequest"] is True, (
        f"the RESPONSE interceptor's input lacked gatewayResponse or gatewayRequest: {saw_resp!r}"
    )
    assert saw_resp["responseStatus"] == 200, (
        f"the RESPONSE interceptor saw statusCode {saw_resp['responseStatus']!r}, expected 200"
    )
    assert (
        nonce in saw_resp["responseBody"] and "requestInterceptorSaw" in saw_resp["responseBody"]
    ), (
        "the RESPONSE interceptor's gatewayResponse body is not the target's reply to the "
        f"rewritten request: {saw_resp['responseBody'][:300]!r}"
    )


def _find_key(value, key):
    """The first dict value under ``key`` anywhere in a decoded JSON document."""
    if isinstance(value, dict):
        if key in value and isinstance(value[key], dict):
            return value[key]
        for item in value.values():
            found = _find_key(item, key)
            if found is not None:
                return found
    if isinstance(value, list):
        for item in value:
            found = _find_key(item, key)
            if found is not None:
                return found
    if isinstance(value, str) and value.startswith("{"):
        return _find_key(json.loads(value), key)
    return None


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _await_status(ctx, read, want, failed, what):
    deadline = time.monotonic() + _budget(ctx, 240.0)
    while True:
        got = read()
        if got["status"] == want:
            return
        assert got["status"] not in failed, (
            f"{what} settled at {got['status']!r}, expected {want!r}: {got.get('statusReasons')!r}"
        )
        assert time.monotonic() < deadline, f"{what} still {got['status']!r}, expected {want!r}"
        time.sleep(2)


def _make_role(ctx, iam, name, principal, statement, account):
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": principal},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statement:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="invoke",
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        )
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
            )
        )
    return arn


def _make_function(ctx, awslambda, name, role_arn, source, env):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    params = dict(
        FunctionName=name,
        Runtime=_RUNTIME,
        Role=role_arn,
        Handler="index.handler",
        Code={"ZipFile": buf.getvalue()},
        Timeout=15,
        Tags={"sim2real": CHECK},
        Environment={"Variables": env},
    )
    created = None
    for attempt in range(10):
        try:
            created = awslambda.create_function(**params)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role minted moments ago may not be assumable by Lambda yet.
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            assert attempt < 9 and _budget(ctx, 120.0) > 10, f"role never assumable: {err!r}"
            time.sleep(min(2 * 2**attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return created["FunctionArn"]


def _create_target(ctx, control, gateway_id, name, function_arn):
    schema = {
        "inlinePayload": [
            {
                "name": _TOOL,
                "description": "Return the arguments it was called with.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"nonce": {"type": "string"}},
                    "required": ["nonce"],
                },
            }
        ]
    }
    target = None
    for attempt in range(10):
        try:
            target = control.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": function_arn, "toolSchema": schema}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway role's fresh trust policy can lag; AgentCore names AssumeRole then.
            if err["Code"] != "ValidationException" or "AssumeRole" not in err["Message"]:
                raise
            assert attempt < 9 and _budget(ctx, 150.0) > 10, f"role never assumable: {err!r}"
            time.sleep(min(3 * 2**attempt, 15))
    target_id = target["targetId"]
    _await_status(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        "READY",
        ("FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"),
        f"gateway target {target_id}",
    )
    return name


def _mcp_call(ctx, endpoint, creds, method, params):
    """One JSON-RPC request to the gateway's MCP endpoint, signed with the check's own identity."""
    data = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    request = AWSRequest(
        method="POST",
        url=endpoint,
        data=data,
        headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": _MCP_VERSION,
        },
    )
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    verify = ctx.http_verify
    tls = (
        {"cert_reqs": "CERT_REQUIRED", "ca_certs": verify}
        if isinstance(verify, str)
        else {"cert_reqs": "CERT_REQUIRED" if verify else "CERT_NONE"}
    )
    http = urllib3.PoolManager(**tls)
    answer = http.request(
        "POST",
        endpoint,
        body=data,
        headers=dict(request.headers.items()),
        retries=False,
        timeout=60.0,
    )
    text = answer.data.decode("utf-8", "replace")
    assert answer.status == 200, f"MCP {method} answered HTTP {answer.status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} answer is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


def _delete_gateway(control, gateway_id):
    """Delete every target, then the gateway, waiting for each to be gone."""
    try:
        pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        target_ids = [t["targetId"] for page in pages for t in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for target_id in target_ids:
        _delete_and_wait(
            lambda t=target_id: control.delete_gateway_target(
                gatewayIdentifier=gateway_id, targetId=t
            ),
            lambda t=target_id: control.get_gateway_target(
                gatewayIdentifier=gateway_id, targetId=t
            ),
        )
    _delete_and_wait(
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
    )


def _delete_and_wait(delete, read, budget_s: float = 240.0):
    deadline = time.monotonic() + budget_s
    deleted = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                deleted = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: still present at status {status!r} after {budget_s}s")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
