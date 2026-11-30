"""gateway-tools-call-without-target-prefix-rejected."""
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

CHECK = "gateway-tools-call-without-target-prefix-rejected"
GROUP = "gateway-lambda-target"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOLS = ("reverse_text",)
_MARK = "TOOLCALL "
# The function logs one marker line per invocation, reports what the gateway handed it and routes
# on the name after the target prefix.
_SOURCE = '''
import json


def main(event, context):
    custom = (context.client_context.custom or {}) if context.client_context else {}
    delivered = custom.get("bedrockAgentCoreToolName", "")
    prefix, sep, tool = delivered.partition("___")
    text = event.get("text", "")
    print("TOOLCALL " + json.dumps({"text": text}))
    if tool == "reverse_text":
        out = text[::-1]
    else:
        out = None
    return {
        "delivered": delivered,
        "prefix": prefix,
        "separator": sep,
        "tool": tool,
        "eventKeys": sorted(event),
        "output": out,
    }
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


def _delete_agentcore(ctx, status, delete, what):
    """Delete once the resource leaves a transitional state, then wait until it is not found."""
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


def _role(ctx, iam, prefix, service, statement, condition=None):
    trust_stmt = {
        "Effect": "Allow",
        "Principal": {"Service": service},
        "Action": "sts:AssumeRole",
    }
    if condition:
        trust_stmt["Condition"] = condition
    name = ctx.unique_name(prefix)[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust_stmt]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")
    )
    return arn


def _function(ctx, iam, awslambda, logs, account):
    name = ctx.unique_name("sim2real-xsvc-tool-")[:64]
    group_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:/aws/lambda/{name}"
    role_arn = _role(
        ctx,
        iam,
        "sim2real-xsvc-toolfn-",
        "lambda.amazonaws.com",
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [group_arn, f"{group_arn}:*"],
        },
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("tool.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def create():
        try:
            return awslambda.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="tool.main",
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
        what="function state",
        cap_s=90,
    )
    assert state == "Active", f"function settled in {state!r}, expected 'Active'"
    return created["FunctionArn"], name


def _invoked_texts(logs, function_name):
    """The texts of every invocation the function has logged so far."""
    texts = []
    kwargs = {"logGroupName": f"/aws/lambda/{function_name}", "filterPattern": '"TOOLCALL"'}
    for _ in range(10):
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return texts
            raise
        for event in page["events"]:
            line = event["message"].strip()
            if line.startswith(_MARK):
                texts.append(json.loads(line[len(_MARK):])["text"])
        if not page.get("nextToken"):
            return texts
        kwargs["nextToken"] = page["nextToken"]
    return texts


def _signed_post(ctx, url, creds, body):
    payload = json.dumps(body).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    }
    req = AWSRequest(method="POST", url=url, data=payload, headers=headers)
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    target_url, route = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", target_url, body=payload, headers={**dict(req.headers.items()), **route}, retries=False
    )
    text = resp.data.decode("utf-8", "replace")
    assert resp.status == 200, f"{body['method']} answered HTTP {resp.status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{body['method']} answer is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Gateway serves a Lambda target's tools only under the target-prefixed name: a tools/call
    naming the bare tool, or the prefix with two underscores, is refused as an unknown tool and
    never invokes the function, while the prefixed name before and after the refusals reaches it.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account = ctx.client("sts").get_caller_identity()["Account"]

    fn_arn, fn_name = _function(ctx, iam, awslambda, logs, account)
    gw_role = _role(
        ctx,
        iam,
        "sim2real-xsvc-gwrole-",
        "bedrock-agentcore.amazonaws.com",
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn},
        {"StringEquals": {"aws:SourceAccount": account}},
    )

    gw = control.create_gateway(
        name=ctx.unique_name("sim2real-bare-")[:48],
        roleArn=gw_role,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
    gw_id = gw["gatewayId"]
    ctx.on_cleanup(
        lambda: _delete_agentcore(
            ctx,
            lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
            lambda: control.delete_gateway(gatewayIdentifier=gw_id),
            "gateway",
        )
    )
    gw_status = _wait_for(
        ctx,
        lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        what="gateway status",
        cap_s=240,
        every_s=2,
    )
    assert gw_status == "READY", f"gateway settled in {gw_status!r}, expected 'READY'"

    target_name = ctx.unique_name("tgt")[:30].replace("_", "-")
    tool_schema = [
        {
            "name": tool,
            "description": f"Apply {tool} to the given text.",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string", "description": "Input text."}},
                "required": ["text"],
            },
        }
        for tool in _TOOLS
    ]

    def create_target():
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gw_id,
                name=target_name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": tool_schema}}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )
        except ClientError as exc:
            # The gateway role's fresh trust policy may not be assumable yet.
            if exc.response["Error"]["Code"] == "ValidationException" and "AssumeRole" in str(exc):
                return None
            raise

    target = _wait_for(ctx, create_target, lambda r: r is not None, what="CreateGatewayTarget", cap_s=120, every_s=5)
    target_id = target["targetId"]
    ctx.on_cleanup(
        lambda: _delete_agentcore(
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
        every_s=2,
    )
    assert t_status == "READY", f"target settled in {t_status!r}, expected 'READY'"

    creds = data._request_signer._credentials.get_frozen_credentials()
    # The published gatewayUrl may already name the MCP path; it is served at /mcp.
    url = gw["gatewayUrl"].rstrip("/")
    if not url.endswith("/mcp"):
        url += "/mcp"

    listed = _signed_post(ctx, url, creds, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    names = sorted(t["name"] for t in listed["result"]["tools"])
    expected_names = sorted(f"{target_name}___{tool}" for tool in _TOOLS)
    assert names == expected_names, f"tools/list advertised {names!r}, expected {expected_names!r}"

    stem = ctx.unique_name("")[-6:]
    qualified = f"{target_name}___{_TOOLS[0]}"

    def call_prefixed(rpc_id, text):
        ok = _signed_post(
            ctx,
            url,
            creds,
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "tools/call",
                "params": {"name": qualified, "arguments": {"text": text}},
            },
        )
        assert "error" not in ok, f"the prefixed tools/call returned a JSON-RPC error: {ok['error']!r}"
        ok_seen = json.loads(ok["result"]["content"][0]["text"])
        assert ok_seen["output"] == text[::-1], (
            f"the prefixed tools/call produced {ok_seen['output']!r}, expected {text[::-1]!r}"
        )

    before, after = f"Before-{stem}", f"After-{stem}"
    call_prefixed(2, before)

    refused_texts = []
    for i, bare in enumerate((_TOOLS[0], f"{target_name}__{_TOOLS[0]}"), start=3):
        text = f"Refused{i}-{stem}"
        refused_texts.append(text)
        refused = _signed_post(
            ctx,
            url,
            creds,
            {
                "jsonrpc": "2.0",
                "id": i,
                "method": "tools/call",
                "params": {"name": bare, "arguments": {"text": text}},
            },
        )
        assert "result" not in refused, (
            f"tools/call with the unqualified name {bare!r} was answered as a tool result: {refused['result']!r}"
        )
        got = (refused["error"]["code"], refused["error"]["message"])
        assert got == (-32602, f"Unknown tool: {bare}"), (
            f"tools/call with the unqualified name {bare!r} answered {got!r}"
        )

    call_prefixed(5, after)

    # Both prefixed calls bracket the refusals, so once both are logged the refusals' would be too.
    seen = _wait_for(
        ctx,
        lambda: _invoked_texts(logs, fn_name),
        lambda texts: before in texts and after in texts,
        what="the prefixed invocations in the function's log",
        cap_s=180,
        every_s=5,
    )
    stray = [t for t in refused_texts if t in seen]
    assert not stray, f"the refused tools/call requests invoked the function {len(stray)} time(s)"
    unexpected = sorted(set(seen) - {before, after})
    assert not unexpected, f"the function logged invocations for texts {unexpected!r}, expected only the prefixed calls"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
