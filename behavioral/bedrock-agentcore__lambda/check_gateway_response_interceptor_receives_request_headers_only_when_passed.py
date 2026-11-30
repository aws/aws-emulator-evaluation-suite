"""gateway-response-interceptor-receives-request-headers-only-when-passed."""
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

CHECK = "gateway-response-interceptor-receives-request-headers-only-when-passed"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_TOOL = "echoNote"
_PROBE_HEADER = "X-Note-Probe"

_TARGET_SOURCE = '''
def handler(event, context):
    return {"note": event.get("note")}
'''

# Replaces the tool result with what the interceptor itself was handed, so the caller reads the
# interceptor's input in the MCP response.
_INTERCEPTOR_SOURCE = '''
import json


def handler(event, context):
    mcp = event["mcp"]
    request = mcp["gatewayRequest"]
    headers = request.get("headers")
    probe = None
    if isinstance(headers, dict):
        for key, value in headers.items():
            if key.lower() == "x-note-probe":
                probe = value
    seen = {
        "version": event.get("interceptorInputVersion"),
        "headerCount": len(headers) if isinstance(headers, dict) else 0,
        "probe": probe,
        "method": request.get("body", {}).get("method"),
        "hasResponse": "gatewayResponse" in mcp,
    }
    original = mcp.get("gatewayResponse", {}).get("body") or {}
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {
            "transformedGatewayResponse": {
                "statusCode": 200,
                "body": {
                    "jsonrpc": "2.0",
                    "id": original.get("id"),
                    "result": {"content": [{"type": "text", "text": json.dumps(seen)}]},
                },
            }
        },
    }
'''


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, probe, done, *, budget_s, what):
    """Poll ``probe`` until ``done`` holds, within the check's remaining time; raise on timeout."""
    left = ctx.time_left()
    budget_s = max(15.0, min(budget_s, (left if left is not None else budget_s) - 90))
    deadline = time.monotonic() + budget_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {last!r}")
        time.sleep(2)


def _role(ctx, iam, service, statements, label):
    """A role trusted by ``service``, carrying only the inline statements given."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="grants"), "NoSuchEntity"))
    return arn


def _function(ctx, lam, role_arn, source, label):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", source)
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    left = ctx.time_left()
    deadline = time.monotonic() + max(20.0, min(90.0, (left if left is not None else 300) - 200))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="fn.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    state = _wait(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s in ("Active", "Failed"), budget_s=90, what=f"{label} active")
    assert state == "Active", f"function {label} settled at {state!r}, expected 'Active'"
    return arn


def _delete_until_gone(ctx, get_status, delete, what):
    """Delete once the resource leaves a transitional status, then wait for not-found."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(60.0, min(300.0, left if left is not None else 300))
    sent = False
    while True:
        try:
            status = get_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            delete()
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present (status {status!r}) at teardown deadline")
        time.sleep(2)


def _ready(ctx, get, what):
    status = _wait(ctx, lambda: get()["status"],
                   lambda s: s in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL",
                                   "SYNCHRONIZE_UNSUCCESSFUL"),
                   budget_s=180, what=what)
    assert status == "READY", f"{what} settled at {status!r}: {get().get('statusReasons')!r}"


def _interceptor(fn_arn, pass_headers):
    return [{
        "interceptor": {"lambda": {"arn": fn_arn}},
        "interceptionPoints": ["RESPONSE"],
        "inputConfiguration": {"passRequestHeaders": pass_headers},
    }]


def _tools_call(ctx, signer_client, url, tool, arguments, extra_headers):
    """One SigV4-signed MCP tools/call to the gateway; returns the parsed JSON-RPC answer."""
    payload = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                          "params": {"name": tool, "arguments": arguments}}).encode()
    headers = {"content-type": "application/json",
               "accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": _MCP_VERSION, **extra_headers}
    creds = getattr(signer_client, "_request_signer")._credentials.get_frozen_credentials()
    request = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    verify = ctx.http_verify
    pool = (urllib3.PoolManager(ca_certs=verify) if isinstance(verify, str)
            else urllib3.PoolManager(cert_reqs="CERT_REQUIRED" if verify else "CERT_NONE"))
    answer = pool.request("POST", url, body=payload, headers=dict(request.headers.items()),
                          retries=False, timeout=60.0)
    text = answer.data.decode("utf-8", "replace")
    assert answer.status == 200, f"tools/call answered HTTP {answer.status}: {text[:300]!r}"
    body = text.strip()
    if not body.startswith("{"):
        frames = [ln[5:].strip() for ln in body.splitlines() if ln.startswith("data:")]
        assert frames, f"tools/call answer is neither JSON nor SSE data: {text[:300]!r}"
        body = frames[-1]
    return json.loads(body)


def _seen(answer):
    assert "error" not in answer, f"tools/call returned a JSON-RPC error: {answer['error']!r}"
    content = answer["result"]["content"]
    assert len(content) == 1 and content[0]["type"] == "text", (
        f"the response is not the interceptor's single text block: {answer['result']!r}"
    )
    return json.loads(content[0]["text"])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx):
    """A gateway RESPONSE interceptor's input carries the caller's request headers in
    gatewayRequest.headers only while passRequestHeaders is true; with it false none reach it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com", [], "hdrfn")
    target_arn = _function(ctx, lam, fn_role, _TARGET_SOURCE, "hdrtarget")
    interceptor_arn = _function(ctx, lam, fn_role, _INTERCEPTOR_SOURCE, "hdrintercept")
    gw_role = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", [{
        "Effect": "Allow", "Action": "lambda:InvokeFunction",
        "Resource": [target_arn, interceptor_arn],
    }], "hdrgw")

    gw_name = ctx.unique_name("sim2real-xsvc-hdr").replace("--", "-")[:48].rstrip("-")
    gateway = control.create_gateway(
        name=gw_name, roleArn=gw_role, authorizerType="AWS_IAM",
        interceptorConfigurations=_interceptor(interceptor_arn, False),
        tags={"sim2real": CHECK},
    )
    gw_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gw_id), "gateway"))
    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"
    assert not (bad := ctx.published_url_mismatch(url)), bad
    _ready(ctx, lambda: control.get_gateway(gatewayIdentifier=gw_id), "gateway")

    target_name = ctx.unique_name("hdrtool").replace("-", "")[:40]
    target_config = {"mcp": {"lambda": {"lambdaArn": target_arn, "toolSchema": {"inlinePayload": [{
        "name": _TOOL, "description": "Return the note it is given.",
        "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}},
                        "required": ["note"]},
    }]}}}}
    target_id = None
    for attempt in range(10):
        try:
            target_id = control.create_gateway_target(
                gatewayIdentifier=gw_id, name=target_name, targetConfiguration=target_config,
                credentialProviderConfigurations=[
                    {"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
            break
        except ClientError as exc:
            # The gateway role's fresh trust policy may not be assumable yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_until_gone(
        ctx, lambda: control.get_gateway_target(gatewayIdentifier=gw_id,
                                                targetId=target_id)["status"],
        lambda: control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=target_id),
        "gateway target"))
    _ready(ctx, lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id),
           "gateway target")

    tool = f"{target_name}___{_TOOL}"
    probe = ctx.unique_name("probe").replace("-", "")[-16:]
    withheld = _seen(_tools_call(ctx, agentcore, url, tool, {"note": "first"},
                                 {_PROBE_HEADER: probe}))
    # An absent field and an empty object both mean no request header reached the interceptor.
    assert withheld == {"version": "1.0", "headerCount": 0, "probe": None,
                        "method": "tools/call", "hasResponse": True}, (
        f"with passRequestHeaders false the interceptor saw {withheld!r}"
    )

    control.update_gateway(
        gatewayIdentifier=gw_id, name=gw_name, roleArn=gw_role, authorizerType="AWS_IAM",
        interceptorConfigurations=_interceptor(interceptor_arn, True),
    )
    _ready(ctx, lambda: control.get_gateway(gatewayIdentifier=gw_id), "updated gateway")
    passed = _wait(
        ctx,
        lambda: _seen(_tools_call(ctx, agentcore, url, tool, {"note": "second"},
                                  {_PROBE_HEADER: probe})),
        lambda s: s.get("probe") == probe, budget_s=60,
        what="interceptor input carrying headers after passRequestHeaders was set",
    )
    assert passed["headerCount"] >= 1 and {k: v for k, v in passed.items() if k != "headerCount"} == {
        "version": "1.0", "probe": probe, "method": "tools/call", "hasResponse": True}, (
        f"with passRequestHeaders true the interceptor saw {passed!r}, expected the probe "
        f"header value {probe!r}"
    )
    config = control.get_gateway(gatewayIdentifier=gw_id)["interceptorConfigurations"]
    assert config[0]["inputConfiguration"]["passRequestHeaders"] is True, (
        f"the gateway reads back interceptor input configuration {config!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
