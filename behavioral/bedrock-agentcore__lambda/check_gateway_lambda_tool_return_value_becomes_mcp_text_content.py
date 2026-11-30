"""gateway-lambda-tool-return-value-becomes-mcp-text-content."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-lambda-tool-return-value-becomes-mcp-text-content"
GROUP = "gateway-lambda-target"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOL = "addAndMirror"
_RUNTIME = "python3.13"

# The tool reports the arguments it computed on and the gateway metadata it was handed, and records
# its own invocation as a tag on itself so the call is observable through the Lambda API.
_TOOL_SOURCE = '''
import boto3

_FN = getattr(boto3, "client")("lambda")


def handler(event, context):
    custom = (context.client_context.custom or {}) if context.client_context else {}
    left = event.get("left", 0)
    right = event.get("right", 0)
    word = str(event.get("word", ""))
    _FN.tag_resource(Resource=context.invoked_function_arn,
                     Tags={"call-" + word: str(left + right)})
    return {
        "total": left + right,
        "mirrored": word[::-1],
        "toolName": custom.get("bedrockAgentCoreToolName"),
        "gatewayId": custom.get("bedrockAgentCoreGatewayId"),
        "targetId": custom.get("bedrockAgentCoreTargetId"),
    }
'''


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An MCP tools/call on a gateway invokes its Lambda target with the arguments and tool metadata,
    and returns the function's JSON result as one text content item of the MCP result.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    fn_arn, fn_name = _make_tool_function(ctx, iam, awslambda, logs)
    gw_role = _make_gateway_role(ctx, iam, [fn_arn])

    gw_name = ctx.unique_name("sim2real-xsvc-gw-")
    gw = control.create_gateway(
        name=gw_name, roleArn=gw_role, authorizerType="AWS_IAM", tags={"sim2real": CHECK}
    )
    gw_id = gw["gatewayId"]
    ctx.on_cleanup(lambda g=gw_id: _drop_gateway(ctx, control, g))
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gw_id), "READY",
            ("FAILED", "UPDATE_UNSUCCESSFUL"), f"gateway {gw_id}")
    assert gw.get("gatewayUrl"), f"CreateGateway published no gatewayUrl: {sorted(gw)!r}"

    target_name = ctx.unique_name("sim2real-xsvc-tgt-")
    target_id = _add_lambda_target(ctx, control, gw_id, target_name, fn_arn)

    url = ctx.endpoint_url(gw["gatewayUrl"]).rstrip("/") + "/mcp"
    creds = _signing_credentials(agentcore)
    qualified = f"{target_name}___{_TOOL}"

    listed = _rpc(ctx, url, creds, "tools/list", {})
    names = [t.get("name") for t in listed.get("result", {}).get("tools", [])]
    assert qualified in names, f"tools/list does not offer {qualified!r}: {listed!r}"

    word = ctx.unique_name("w")
    left, right = 1234, 4321
    reply = _rpc(ctx, url, creds, "tools/call",
                 {"name": qualified, "arguments": {"left": left, "right": right, "word": word}})
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply!r}"
    result = reply["result"]
    assert result.get("isError") is False, f"tools/call result isError is not False: {result!r}"
    content = result.get("content")
    assert isinstance(content, list) and len(content) == 1, (
        f"expected exactly one content item for one Lambda return value, got {content!r}"
    )
    assert content[0].get("type") == "text", f"content item is not text: {content[0]!r}"
    returned = json.loads(content[0]["text"])
    expected = {
        "total": left + right,
        "mirrored": word[::-1],
        "toolName": qualified,
        "gatewayId": gw_id,
        "targetId": target_id,
    }
    assert returned == expected, (
        f"the text content does not carry the Lambda's JSON result: got {returned!r}, "
        f"expected {expected!r}"
    )

    # Independent read at the function: the invocation the tool call made is recorded on it.
    tag_key = f"call-{word}"
    tags_now = _poll(ctx, lambda: awslambda.list_tags(Resource=fn_arn)["Tags"],
                     lambda t: tag_key in t, f"tag {tag_key} on the tool function")
    assert tags_now[tag_key] == str(left + right), (
        f"the function recorded {tags_now[tag_key]!r} for this call, expected {str(left + right)!r}"
    )


def _signing_credentials(client):
    """Frozen credentials of a ctx client, so the raw MCP POST signs as the check itself."""
    raw = client._request_signer._credentials
    return raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw


def _rpc(ctx, url, creds, method, params):
    """A SigV4-signed JSON-RPC POST to the gateway's MCP path; returns the parsed reply."""
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    request = AWSRequest(method="POST", url=url, data=body, headers={
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    })
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(request)
    resp = requests.post(url, data=body, headers=dict(request.headers.items()),
                         verify=ctx.http_verify, timeout=90)
    assert resp.status_code == 200, f"{method} answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    text = resp.text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{method} reply is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


def _poll(ctx, read, done, what, *, cap_s=120.0):
    """Read until ``done``; raise naming ``what`` and the last read when the bounded wait ends."""
    deadline = time.monotonic() + max(10.0, min(cap_s, (ctx.time_left() or cap_s) - 30.0))
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(2)


def _retry(ctx, attempt, what, *, attempts=10):
    """Up to ``attempts`` tries of ``attempt`` with backoff, stopping early as time runs out."""
    pause = 2.0
    for _ in range(attempts):
        got = attempt()
        if got is not None:
            return got
        left = ctx.time_left()
        if left is not None and left < pause + 60.0:
            break
        time.sleep(pause)
        pause = min(pause * 1.7, 20.0)
    raise AssertionError(f"gave up waiting for {what} after {attempts} attempts")


def _settle(ctx, read, want, failed, what):
    """Poll a gateway resource's status out of its transitional states and assert ``want``."""
    status = _poll(ctx, lambda: read()["status"], lambda s: s == want or s in failed, what,
                   cap_s=240.0)
    assert status == want, f"{what} settled at {status!r}: {read().get('statusReasons')!r}"


def _add_lambda_target(ctx, control, gw_id, name, fn_arn):
    """Attach the function as an MCP Lambda target with one inline tool; wait until READY."""
    schema = {
        "name": _TOOL,
        "description": "Add two integers and mirror a word.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "left": {"type": "integer", "description": "first addend"},
                "right": {"type": "integer", "description": "second addend"},
                "word": {"type": "string", "description": "word to mirror"},
            },
            "required": ["left", "right", "word"],
        },
    }
    kwargs = {
        "gatewayIdentifier": gw_id,
        "name": name,
        "targetConfiguration": {"mcp": {"lambda": {
            "lambdaArn": fn_arn, "toolSchema": {"inlinePayload": [schema]}}}},
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }

    def attempt():
        try:
            return control.create_gateway_target(**kwargs)
        except ClientError as exc:
            # A fresh gateway role's trust and inline policy propagate late; only those waits.
            if exc.response["Error"]["Code"] == "ValidationException" and (
                    "AssumeRole" in str(exc) or "lacks permission to invoke" in str(exc)):
                return None
            raise

    created = _retry(ctx, attempt, "the gateway role to be assumable")
    tid = created["targetId"]
    _settle(ctx, lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=tid),
            "READY", ("FAILED", "UPDATE_UNSUCCESSFUL", "SYNCHRONIZE_UNSUCCESSFUL"),
            f"target {tid}")
    return tid


def _make_gateway_role(ctx, iam, fn_arns):
    """A role AgentCore assumes for this account only, allowed to invoke the given functions."""
    name = ctx.unique_name("sim2real-xsvc-gwrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="invoke-tools", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arns}]}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="invoke-tools"),
        "NoSuchEntity"))
    return arn


def _make_tool_function(ctx, iam, awslambda, logs):
    """The tool function and its execution role, which may only tag the function itself."""
    fn_name = ctx.unique_name("sim2real-xsvc-tool-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    role = ctx.unique_name("sim2real-xsvc-fnrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="self-tag", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="self-tag"), "NoSuchEntity"))

    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("tool.py", _TOOL_SOURCE)
    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn_name}": _reap_log_group(logs, g))

    def attempt():
        try:
            return awslambda.create_function(
                FunctionName=fn_name, Runtime=_RUNTIME, Role=role_arn, Handler="tool.handler",
                Code={"ZipFile": zipped.getvalue()}, Timeout=30, Tags={"sim2real": CHECK})
        except ClientError as exc:
            # A new execution role is not assumable by Lambda at once; only that refusal waits.
            if exc.response["Error"]["Code"] == "InvalidParameterValueException" and (
                    "cannot be assumed" in str(exc)):
                return None
            raise

    _retry(ctx, attempt, "the execution role to be assumable")
    ctx.on_cleanup(_teardown(lambda n=fn_name: awslambda.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    awslambda.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_arn, fn_name


def _drop_gateway(ctx, control, gw_id):
    """Delete every target, then the gateway, each waited to not-found."""
    try:
        targets = [t["targetId"] for page in control.get_paginator("list_gateway_targets")
                   .paginate(gatewayIdentifier=gw_id) for t in page.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in targets:
        _delete_until_gone(
            lambda t=tid: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=t),
            lambda t=tid: control.delete_gateway_target(gatewayIdentifier=gw_id, targetId=t),
            f"target {tid}")
    _delete_until_gone(lambda: control.get_gateway(gatewayIdentifier=gw_id),
                       lambda: control.delete_gateway(gatewayIdentifier=gw_id), f"gateway {gw_id}")


def _delete_until_gone(read, delete, what, *, budget_s=240.0):
    """Issue the delete once the resource is out of a transitional state; wait for not-found."""
    deadline = time.monotonic() + budget_s
    asked = False
    pause = 2.0
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                asked = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                if exc.response["Error"]["Code"] not in ("ConflictException",
                                                          "ValidationException"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present ({status}) after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
