"""gateway-authenticate-only-tool-call-without-ticket-rejected-by-interceptor."""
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

CHECK = "gateway-authenticate-only-tool-call-without-ticket-rejected-by-interceptor"
GROUP = "gateway-interceptors"
SERVICES = ["bedrock-agentcore", "lambda"]

_RUNTIME = "python3.13"
_MCP_VERSION = "2025-03-26"
_TOOL = "recordServed"
_TICKET_HEADER = "X-Access-Ticket"
_REFUSAL = {"code": -32003, "message": "access ticket refused"}

# Request interceptor that makes the authorization decision: a tools/call without the expected
# ticket header is answered by the interceptor itself, so the target is never called.
_GATE_SOURCE = '''
import os


def handler(event, context):
    request = (event.get("mcp") or {}).get("gatewayRequest") or {}
    body = request.get("body") or {}
    if body.get("method") == "tools/call":
        lowered = {str(k).lower(): v for k, v in (request.get("headers") or {}).items()}
        if lowered.get("x-access-ticket") != os.environ["EXPECTED_TICKET"]:
            refusal = {"code": -32003, "message": "access ticket refused"}
            return {
                "interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayResponse": {
                    "statusCode": 200,
                    "body": {"jsonrpc": "2.0", "id": body.get("id"), "error": refusal},
                }},
            }
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
'''

_TARGET_SOURCE = '''
def handler(event, context):
    print("served " + event["marker"])
    return {"served": event["marker"]}
'''


def _budget(ctx, want: float, floor: float = 15.0) -> float:
    """``want`` seconds, cut to what the runner has left, never below ``floor``."""
    left = ctx.time_left()
    return want if left is None else max(floor, min(want, left - 60.0))


def _wait_for(read, done, *, budget_s: float, pause_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    end = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause_s)
        value = read()
    return value


def _teardown(undo, *gone_codes: str):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, service: str, prefix: str) -> tuple[str, str]:
    """A role only ``service`` may assume, from this account; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    statement = {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
    if service != "lambda.amazonaws.com":
        statement["Condition"] = {"StringEquals": {"aws:SourceAccount": ctx.account}}
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _function(ctx, awslambda, logs, role_arn: str, prefix: str, source: str,
              env: dict, name: str = "") -> tuple[str, str]:
    """Create an Active function from ``source``; return its (name, ARN)."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    fn = name or ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="main.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=20, Tags={"sim2real": CHECK},
                Environment={"Variables": env},
            )
        except ClientError as exc:
            # A fresh role is not yet assumable by Lambda; only that refusal is waited out.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                "assume" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    created = _wait_for(create, lambda r: r is not None, budget_s=_budget(ctx, 90.0),
                        pause_s=2.0, what=f"CreateFunction {fn} accepting its role")
    ctx.on_cleanup(_teardown(lambda: awslambda.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    state = _wait_for(
        lambda: awslambda.get_function_configuration(FunctionName=fn)["State"],
        lambda s: s in ("Active", "Failed"), budget_s=_budget(ctx, 90.0), pause_s=2.0,
        what=f"function {fn} leaving Pending",
    )
    assert state == "Active", f"function {fn} settled at {state!r}, expected 'Active'"
    return fn, created["FunctionArn"]


def _gone(read, budget_s: float, what: str) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException."""
    end = time.monotonic() + budget_s
    while True:
        try:
            last = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{what} still present after {budget_s:.0f}s: {last!r}")
        time.sleep(2)


def _delete_gateway(ctx, control, gateway_id: str) -> None:
    """Delete every target, then the gateway, waiting for each to disappear."""
    pages = control.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
    try:
        target_ids = [t["targetId"] for page in pages for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for target_id in target_ids:
        _teardown(lambda t=target_id: control.delete_gateway_target(
            gatewayIdentifier=gateway_id, targetId=t), "ResourceNotFoundException")()
        _gone(lambda t=target_id: control.get_gateway_target(
            gatewayIdentifier=gateway_id, targetId=t)["status"],
            _budget(ctx, 120.0), f"gateway target {target_id}")
    _teardown(lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
              "ResourceNotFoundException")()
    _gone(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
          _budget(ctx, 180.0), "gateway")


def _settled(ctx, control, gateway_id: str) -> None:
    """Wait for the gateway to reach READY."""
    status = _wait_for(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED", "UPDATE_UNSUCCESSFUL"),
        budget_s=_budget(ctx, 240.0), pause_s=2.0, what="gateway settling",
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"


def _signing_credentials(client):
    """The frozen credentials the ctx client signs with, so raw requests sign as the check does."""
    creds = client._request_signer._credentials
    return creds.get_frozen_credentials() if hasattr(creds, "get_frozen_credentials") else creds


def _json_rpc(text: str) -> dict:
    """A JSON-RPC message from a plain JSON body or the last SSE data frame."""
    text = text.strip()
    if text.startswith("{"):
        return json.loads(text)
    frames = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    assert frames, f"the answer is neither JSON nor SSE data frames: {text[:300]!r}"
    return json.loads(frames[-1])


def _post(ctx, client, url: str, payload: bytes, headers: dict, *, sign: bool):
    """POST ``payload`` to the gateway, SigV4-signed with the check's credentials when ``sign``."""
    if sign:
        request = AWSRequest(method="POST", url=url, data=payload, headers=dict(headers))
        SigV4Auth(_signing_credentials(client), "bedrock-agentcore", ctx.region).add_auth(request)
        headers = dict(request.headers.items())
    target, extra = ctx.endpoint_route(url)
    reply = urllib3.PoolManager().request("POST", target, body=payload,
                                          headers={**headers, **extra}, retries=False)
    return reply.status, reply.data.decode("utf-8", "replace")


def _served(logs, group: str, marker: str) -> list:
    """Log lines in ``group`` naming ``marker``; none while the group does not exist yet."""
    try:
        events = logs.filter_log_events(logGroupName=group, filterPattern=f'"{marker}"')["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e["message"].strip() for e in events]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An AUTHENTICATE_ONLY gateway still refuses unsigned calls but leaves the decision to its
    request interceptor: a signed tools/call without the ticket gets the interceptor's refusal and
    never reaches the Lambda target, while the same call with the ticket does.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    ticket = ctx.unique_name("ticket-")
    _, gate_role_arn = _role(ctx, iam, "lambda.amazonaws.com", "sim2real-xsvc-gatefn-")
    _, gate_arn = _function(ctx, awslambda, logs, gate_role_arn, "sim2real-xsvc-gate-",
                            _GATE_SOURCE, {"EXPECTED_TICKET": ticket})

    tgt_role, tgt_role_arn = _role(ctx, iam, "lambda.amazonaws.com", "sim2real-xsvc-srvfn-")
    target_fn = ctx.unique_name("sim2real-xsvc-served-")
    group = f"/aws/lambda/{target_fn}"
    iam.put_role_policy(
        RoleName=tgt_role, PolicyName="write-own-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                         f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"],
        }]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=tgt_role, PolicyName="write-own-logs"), "NoSuchEntity"))
    _, target_arn = _function(ctx, awslambda, logs, tgt_role_arn, "", _TARGET_SOURCE, {},
                              name=target_fn)

    gw_role, gw_role_arn = _role(ctx, iam, "bedrock-agentcore.amazonaws.com", "sim2real-xsvc-authgw-")
    iam.put_role_policy(
        RoleName=gw_role, PolicyName="invoke-own-functions",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction",
            "Resource": [gate_arn, target_arn],
        }]}),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=gw_role, PolicyName="invoke-own-functions"), "NoSuchEntity"))

    gateway = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-authgw-"), roleArn=gw_role_arn,
        authorizerType="AUTHENTICATE_ONLY",
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": gate_arn}},
            "interceptionPoints": ["REQUEST"],
            "inputConfiguration": {"passRequestHeaders": True},
        }],
        tags={"sim2real": CHECK},
    )
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _delete_gateway(ctx, control, gateway_id))
    _settled(ctx, control, gateway_id)
    # The MCP JSON-RPC surface sits at /mcp under the published gateway URL.
    url = gateway["gatewayUrl"].rstrip("/") + "/mcp"

    target_name = ctx.unique_name("served-")
    tool = {
        "name": _TOOL,
        "description": "Record that the call was served, naming its marker.",
        "inputSchema": {
            "type": "object",
            "properties": {"marker": {"type": "string", "description": "A caller-chosen marker."}},
            "required": ["marker"],
        },
    }
    target_args = {
        "gatewayIdentifier": gateway_id, "name": target_name,
        "targetConfiguration": {"mcp": {"lambda": {
            "lambdaArn": target_arn, "toolSchema": {"inlinePayload": [tool]}}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }

    def create_target():
        try:
            return control.create_gateway_target(**target_args)
        except ClientError as exc:
            # The gateway re-checks that it can assume its new role; wait only that out.
            if exc.response["Error"]["Code"] == "ValidationException" and (
                "AssumeRole" in exc.response["Error"]["Message"]
            ):
                return None
            raise

    target = _wait_for(create_target, lambda r: r is not None, budget_s=_budget(ctx, 120.0),
                       pause_s=2.0, what="CreateGatewayTarget accepting the gateway role")
    target_status = _wait_for(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id,
                                           targetId=target["targetId"])["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL", "UPDATE_UNSUCCESSFUL"),
        budget_s=_budget(ctx, 180.0), pause_s=2.0, what="gateway target settling",
    )
    assert target_status == "READY", f"gateway target settled at {target_status!r}, expected 'READY'"
    qualified = f"{target_name}___{_TOOL}"

    def call(marker: str) -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                           "params": {"name": qualified, "arguments": {"marker": marker}}}).encode()

    base = {"content-type": "application/json", "accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": _MCP_VERSION}

    # The gateway still authenticates: an unsigned call carrying the right ticket is refused.
    unsigned_marker = ctx.unique_name("unsigned-")
    status, text = _post(ctx, agentcore, url, call(unsigned_marker),
                         {**base, _TICKET_HEADER: ticket}, sign=False)
    assert status == 401, f"an unsigned call answered HTTP {status}, expected 401: {text[:300]!r}"

    # Signed but without the ticket: the interceptor's decision is the answer.
    refused_marker = ctx.unique_name("refused-")
    status, text = _post(ctx, agentcore, url, call(refused_marker),
                         {**base, _TICKET_HEADER: "wrong-" + ticket}, sign=True)
    assert status == 200, f"the refused call answered HTTP {status}: {text[:300]!r}"
    refused = _json_rpc(text)
    assert refused.get("error") == _REFUSAL and "result" not in refused, (
        f"a signed call with the wrong ticket answered {refused!r}, expected the interceptor's "
        f"refusal {_REFUSAL!r} and no result"
    )

    # Positive control: the identical signed call with the ticket reaches the target.
    served_marker = ctx.unique_name("served-")
    sent = time.monotonic()
    status, text = _post(ctx, agentcore, url, call(served_marker),
                         {**base, _TICKET_HEADER: ticket}, sign=True)
    assert status == 200, f"the ticketed call answered HTTP {status}: {text[:300]!r}"
    served = _json_rpc(text)
    assert "error" not in served, f"the ticketed call was refused: {served['error']!r}"
    answer = json.loads(served["result"]["content"][0]["text"])
    assert answer == {"served": served_marker}, f"the target answered {answer!r}"

    latency, lines = _latency(lambda: _served(logs, group, served_marker), sent,
                              budget_s=_budget(ctx, 120.0))
    assert lines == [f"served {served_marker}"], f"the target logged {lines!r} for the served call"
    # Absence has no event to wait for, so it is read over a window calibrated on the served
    # call: its full latency from POST to first log line, tripled. The refused calls were sent
    # before it, so a target that ran them would have logged them well inside that window.
    leaked = _absent_for(lambda: _served(logs, group, refused_marker) +
                         _served(logs, group, unsigned_marker), latency)
    assert leaked == [], f"refused calls still reached the target: {leaked!r}"


def _latency(observe, start: float, *, budget_s: float):
    """``(seconds since start, result)`` once ``observe()`` first returns something truthy."""
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the served call left no log line within {budget_s:.0f}s")
        time.sleep(1)


def _absent_for(observe, latency_s: float, *, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, 3 * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, 3 * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
