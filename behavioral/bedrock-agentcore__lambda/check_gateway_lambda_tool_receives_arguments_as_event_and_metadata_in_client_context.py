"""gateway-lambda-tool-receives-arguments-as-event-and-metadata-in-client-context."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-lambda-tool-receives-arguments-as-event-and-metadata-in-client-context"
GROUP = "cross-service"
SERVICES = ["bedrock-agentcore", "lambda"]

_MCP_VERSION = "2025-03-26"
_TOOL = "describeParcel"
_RPC_ID = 4217
_FUNCTION_SOURCE = '''
import json
import time

import boto3

_FN = getattr(boto3, "client")("lambda")


def handler(event, context):
    """Echo the event and the client-context custom map, and tag this function with the call."""
    cc = context.client_context
    custom = dict(cc.custom or {}) if cc is not None and cc.custom is not None else None
    marker = event.get("parcelRef") if isinstance(event, dict) else None
    tagged = None
    if marker and custom:
        own_arn = ":".join(context.invoked_function_arn.split(":")[:7])
        value = str(custom.get("bedrockAgentCoreToolName", "absent"))[:256]
        for attempt in range(8):
            try:
                _FN.tag_resource(Resource=own_arn, Tags={"seen-" + marker: value})
                tagged = True
                break
            except _FN.exceptions.ClientError as exc:
                # The execution role's inline grant can take a few seconds to reach Lambda.
                if exc.response["Error"]["Code"] != "AccessDeniedException":
                    raise
                tagged = False
                time.sleep(min(2 ** attempt * 0.5, 4))
    return {"event": event, "custom": custom, "tagged": tagged}
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A gateway tools/call hands the Lambda target only the tool arguments as its event, and the
    tool, gateway and target identity in context.client_context.custom; a tag the function writes
    from that context is readable at Lambda afterwards.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    account = ctx.account

    function_name = ctx.unique_name("sim2real-xsvc-gwtool-")
    function_arn_form = f"arn:aws:lambda:{ctx.region}:{account}:function:{function_name}"
    exec_role_arn = _execution_role(ctx, iam, function_arn_form)
    function_arn = _create_function(ctx, awslambda, function_name, exec_role_arn)
    gateway_role_arn = _gateway_role(ctx, iam, function_arn, account)

    gateway_id, gateway_url = _create_gateway(ctx, control, gateway_role_arn)
    target_name = "parcels" + ctx.unique_name("").replace("-", "")[:10]
    target_id = _create_lambda_target(ctx, control, gateway_id, target_name, function_arn)

    endpoint = gateway_url
    creds = agentcore._request_signer._credentials.get_frozen_credentials()
    qualified = f"{target_name}___{_TOOL}"

    listed = _rpc(ctx, endpoint, creds, "tools/list", {})
    names = sorted(t["name"] for t in listed["result"]["tools"])
    assert qualified in names, (
        f"tools/list does not advertise {qualified!r}; it lists {names!r}"
    )

    marker = "p" + ctx.unique_name("").replace("-", "")[:12]
    arguments = {"parcelRef": marker, "weightGrams": 1250}
    called = _rpc(ctx, endpoint, creds, "tools/call", {"name": qualified, "arguments": arguments})
    assert "error" not in called, f"tools/call returned a JSON-RPC error: {called['error']!r}"
    result = called["result"]
    assert result.get("isError") is not True, f"tools/call reported a tool error: {result!r}"
    texts = [c.get("text") for c in result.get("content", []) if c.get("type") == "text"]
    assert len(texts) == 1, f"expected one text content item from the Lambda tool, got {result!r}"
    echoed = json.loads(texts[0])

    assert echoed["event"] == arguments, (
        f"the Lambda event is {echoed['event']!r}, expected exactly the tool arguments "
        f"{arguments!r} with no request envelope around them"
    )
    custom = echoed["custom"]
    assert isinstance(custom, dict), (
        f"context.client_context.custom inside the Lambda target is {custom!r}, expected a map"
    )
    assert custom.get("bedrockAgentCoreToolName") == qualified, (
        f"bedrockAgentCoreToolName is {custom.get('bedrockAgentCoreToolName')!r}, expected "
        f"{qualified!r} (target name, three underscores, tool name)"
    )
    assert custom.get("bedrockAgentCoreGatewayId") == gateway_id, (
        f"bedrockAgentCoreGatewayId is {custom.get('bedrockAgentCoreGatewayId')!r}, expected the "
        "id CreateGateway returned"
    )
    assert custom.get("bedrockAgentCoreTargetId") == target_id, (
        f"bedrockAgentCoreTargetId is {custom.get('bedrockAgentCoreTargetId')!r}, expected the id "
        "CreateGatewayTarget returned"
    )
    assert custom.get("bedrockAgentCoreMessageVersion") == "1.0", (
        f"bedrockAgentCoreMessageVersion is {custom.get('bedrockAgentCoreMessageVersion')!r}, "
        "expected '1.0'"
    )
    for key in ("bedrockAgentCoreAwsRequestId", "bedrockAgentCoreMcpMessageId"):
        assert isinstance(custom.get(key), str) and custom[key], (
            f"{key} in the client context is {custom.get(key)!r}, expected a non-empty string"
        )
    assert echoed["tagged"] is True, (
        f"the function could not record the call on itself: tagged={echoed['tagged']!r}"
    )

    tag_key = "seen-" + marker
    recorded = _poll(
        ctx,
        lambda: awslambda.list_tags(Resource=function_arn)["Tags"].get(tag_key),
        lambda v: v is not None,
        what=f"tag {tag_key!r} on the Lambda target",
        cap_s=30,
    )
    assert recorded == qualified, (
        f"ListTags shows {tag_key}={recorded!r}, expected the qualified tool name {qualified!r} "
        "the function read from its client context"
    )


def _budget(ctx, cap_s, floor_s=10.0, reserve_s=45.0):
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - reserve_s))


def _poll(ctx, read, done, *, what, cap_s, step_s=2.0):
    """Read until done(value) holds, raising with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in time; last read {value!r}")
        time.sleep(step_s)
        value = read()
    return value


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _execution_role(ctx, iam, function_arn_form):
    name = ctx.unique_name("sim2real-xsvc-gwfn-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:TagResource",
                       "Resource": function_arn_form}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="self-tag", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="self-tag"), "NoSuchEntity"))
    return arn


def _create_function(ctx, awslambda, name, role_arn):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("tool.py", _FUNCTION_SOURCE)
    params = dict(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="tool.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    )
    deadline = time.monotonic() + _budget(ctx, 90)
    attempt = 0
    while True:
        try:
            arn = awslambda.create_function(**params)["FunctionArn"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A just-created execution role is refused until IAM propagates it to Lambda.
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "")
                    or attempt >= 9 or time.monotonic() >= deadline):
                raise
            attempt += 1
            time.sleep(min(2.0 * attempt, 8.0))  # poll-interval: IAM propagation backoff
    ctx.on_cleanup(_teardown(
        lambda: awslambda.delete_function(FunctionName=name), "ResourceNotFoundException"))
    state = _poll(
        ctx, lambda: awslambda.get_function_configuration(FunctionName=name)["State"],
        lambda s: s in ("Active", "Failed"), what=f"function {name} leaving Pending", cap_s=90,
    )
    assert state == "Active", f"function {name} settled in State {state!r}, expected 'Active'"
    return arn


def _gateway_role(ctx, iam, function_arn, account):
    name = ctx.unique_name("sim2real-xsvc-gwrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": function_arn}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-tool", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-tool"), "NoSuchEntity"))
    return arn


def _create_gateway(ctx, control, role_arn):
    name = re.sub(r"[^0-9a-zA-Z]", "", ctx.unique_name("sim2realgw"))
    created = control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gateway_id = created["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _delete_gateway(control, gid))
    assert re.fullmatch(r"(?:[0-9a-z]-?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"CreateGateway gatewayId of length {len(gateway_id)} is not <name>-<10 lowercase "
        f"alphanumerics>"
    )
    url = created.get("gatewayUrl")
    assert url, f"CreateGateway returned no gatewayUrl: {sorted(created)!r}"
    assert not (problem := ctx.published_url_mismatch(url)), problem
    status = _poll(
        ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"), what=f"gateway {gateway_id} settling", cap_s=180,
    )
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"
    # The MCP JSON-RPC surface is the /mcp path under the published gateway URL.
    base = url if url.rstrip("/").endswith("/mcp") else url.rstrip("/") + "/mcp"
    return gateway_id, ctx.endpoint_url(base)


def _create_lambda_target(ctx, control, gateway_id, target_name, function_arn):
    schema = {
        "name": _TOOL,
        "description": "Describe a parcel by its reference and weight.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "parcelRef": {"type": "string", "description": "Parcel reference."},
                "weightGrams": {"type": "integer", "description": "Weight in grams."},
            },
            "required": ["parcelRef", "weightGrams"],
        },
    }
    params = dict(
        gatewayIdentifier=gateway_id, name=target_name,
        targetConfiguration={"mcp": {"lambda": {
            "lambdaArn": function_arn, "toolSchema": {"inlinePayload": [schema]}}}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    )
    deadline = time.monotonic() + _budget(ctx, 120)
    attempt = 0
    while True:
        try:
            target_id = control.create_gateway_target(**params)["targetId"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The gateway role's fresh trust policy or inline grant may not have propagated yet.
            propagating = err["Code"] == "ValidationException" and (
                "AssumeRole" in err.get("Message", "")
                or "role lacks permission" in err.get("Message", ""))
            if not propagating or attempt >= 9 or time.monotonic() >= deadline:
                raise
            attempt += 1
            time.sleep(min(2.0 * attempt, 10.0))  # poll-interval: IAM propagation backoff
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", target_id), (
        f"CreateGatewayTarget targetId of length {len(target_id)} is not 10 alphanumerics"
    )
    status = _poll(
        ctx,
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s in ("READY", "FAILED", "SYNCHRONIZE_UNSUCCESSFUL"),
        what=f"target {target_id} settling", cap_s=180,
    )
    assert status == "READY", f"gateway target settled at {status!r}, expected 'READY'"
    return target_id


def _gone_or_wait(read_status, delete, what, budget_s):
    """Delete once the resource is out of a transitional status, then wait for not-found."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            status = read_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() >= deadline:
            raise AssertionError(f"teardown: {what} still present (status {status!r})")
        time.sleep(2.0)


def _delete_gateway(control, gateway_id):
    try:
        items = [t["targetId"] for page in control.get_paginator("list_gateway_targets").paginate(
            gatewayIdentifier=gateway_id) for t in page["items"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in items:
        _gone_or_wait(
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t)["status"],
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            f"gateway target {tid}", 25,
        )
    _gone_or_wait(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        f"gateway {gateway_id}", 30,
    )


def _rpc(ctx, endpoint, creds, method, params):
    """POST one SigV4-signed JSON-RPC request to the gateway's MCP path and parse the answer."""
    body = json.dumps({"jsonrpc": "2.0", "id": _RPC_ID, "method": method, "params": params})
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "mcp-protocol-version": _MCP_VERSION,
    }
    request = AWSRequest(method="POST", url=endpoint, data=body.encode(), headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    url, route = ctx.endpoint_route(endpoint)
    http = urllib3.PoolManager(cert_reqs="CERT_REQUIRED" if ctx.http_verify else "CERT_NONE",
                               **({"ca_certs": ctx.http_verify}
                                  if isinstance(ctx.http_verify, str) else {}))
    resp = http.request("POST", url, body=body.encode(),
                        headers={**dict(request.headers.items()), **route}, retries=False)
    text = resp.data.decode("utf-8", "replace")
    assert resp.status == 200, f"MCP {method} answered HTTP {resp.status}: {text[:300]!r}"
    stripped = text.strip()
    if not stripped.startswith("{"):
        frames = [ln[5:].strip() for ln in stripped.splitlines() if ln.startswith("data:")]
        assert frames, f"MCP {method} answer is neither JSON nor SSE data: {text[:300]!r}"
        stripped = frames[-1]
    return json.loads(stripped)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
