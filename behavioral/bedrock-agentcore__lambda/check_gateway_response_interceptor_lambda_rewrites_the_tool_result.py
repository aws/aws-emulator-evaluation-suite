"""gateway-response-interceptor-lambda-rewrites-the-tool-result."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-response-interceptor-lambda-rewrites-the-tool-result"
GROUP = "gateway-interceptor"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOL = "addAndMirror"
_RUNTIME = "python3.13"

_TOOL_SOURCE = '''
def handler(event, context):
    word = str(event.get("word", ""))
    return {"total": event.get("left", 0) + event.get("right", 0), "mirrored": word[::-1]}
'''

# The interceptor replaces a tools/call result with a digest of the text the target produced plus
# that text, records the digest on itself, and hands every other response back unchanged.
_INTERCEPTOR_SOURCE = '''
import hashlib

import boto3

_FN = getattr(boto3, "client")("lambda")


def handler(event, context):
    mcp = event.get("mcp") or {}
    request = (mcp.get("gatewayRequest") or {}).get("body") or {}
    response = mcp.get("gatewayResponse") or {}
    body = response.get("body") or {}
    result = body.get("result") if isinstance(body, dict) else None
    if request.get("method") == "tools/call" and isinstance(result, dict):
        text = "".join(c.get("text", "") for c in result.get("content", [])
                       if c.get("type") == "text")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        word = str(((request.get("params") or {}).get("arguments") or {}).get("word", ""))
        _FN.tag_resource(Resource=context.invoked_function_arn, Tags={"seen-" + word: digest})
        body = {"jsonrpc": "2.0", "id": body.get("id"), "result": {"isError": False, "content": [
            {"type": "text", "text": "digest:" + digest}, {"type": "text", "text": text}]}}
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
        "statusCode": response.get("statusCode", 200), "body": body}}}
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
    """A gateway's RESPONSE interceptor Lambda receives the Lambda target's MCP result and the
    caller gets the interceptor's transformedGatewayResponse in its place; other replies pass on.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    awslambda = ctx.client("lambda")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")

    tool_arn = _make_function(ctx, iam, awslambda, logs, "sim2real-xsvc-tool-", _TOOL_SOURCE,
                              self_tag=False)
    icpt_arn = _make_function(ctx, iam, awslambda, logs, "sim2real-xsvc-icpt-",
                              _INTERCEPTOR_SOURCE, self_tag=True)
    gw_role = _make_gateway_role(ctx, iam, [tool_arn, icpt_arn])

    gw = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-gw-"), roleArn=gw_role, authorizerType="AWS_IAM",
        interceptorConfigurations=[{
            "interceptor": {"lambda": {"arn": icpt_arn}},
            "interceptionPoints": ["RESPONSE"],
            "inputConfiguration": {"passRequestHeaders": False},
        }],
        tags={"sim2real": CHECK},
    )
    gw_id = gw["gatewayId"]
    ctx.on_cleanup(lambda g=gw_id: _drop_gateway(ctx, control, g))
    _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gw_id), "READY",
            ("FAILED", "UPDATE_UNSUCCESSFUL"), f"gateway {gw_id}")
    assert gw.get("gatewayUrl"), f"CreateGateway published no gatewayUrl: {sorted(gw)!r}"
    configured = control.get_gateway(gatewayIdentifier=gw_id).get("interceptorConfigurations")
    assert [c["interceptor"]["lambda"]["arn"] for c in configured or []] == [icpt_arn], (
        f"GetGateway does not show the one RESPONSE interceptor configured: {configured!r}"
    )

    target_name = ctx.unique_name("sim2real-xsvc-tgt-")
    _add_lambda_target(ctx, control, gw_id, target_name, tool_arn)

    url = ctx.endpoint_url(gw["gatewayUrl"]).rstrip("/") + "/mcp"
    creds = _signing_credentials(agentcore)
    qualified = f"{target_name}___{_TOOL}"

    listed = _rpc(ctx, url, creds, "tools/list", {})
    names = [t.get("name") for t in listed.get("result", {}).get("tools", [])]
    assert qualified in names, (
        f"tools/list, handed back unchanged by the interceptor, does not offer {qualified!r}: "
        f"{listed!r}"
    )

    word = ctx.unique_name("w")
    left, right = 2718, 3141
    reply = _rpc(ctx, url, creds, "tools/call",
                 {"name": qualified, "arguments": {"left": left, "right": right, "word": word}})
    assert "error" not in reply, f"tools/call answered a JSON-RPC error: {reply!r}"
    assert reply.get("id") == 7, f"the rewritten reply lost the request id: {reply!r}"
    content = reply["result"].get("content")
    assert isinstance(content, list) and len(content) == 2, (
        f"expected the interceptor's two content items in place of the target's one: {reply!r}"
    )
    original = content[1].get("text", "")
    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()
    assert content[0].get("text") == f"digest:{digest}", (
        f"first content item {content[0]!r} is not the digest of the second, {digest!r}"
    )
    produced = json.loads(original)
    assert produced == {"total": left + right, "mirrored": word[::-1]}, (
        f"the interceptor was handed {produced!r}, not the Lambda target's result"
    )

    # Independent read at the interceptor function: it recorded the digest of what it rewrote.
    tag_key = f"seen-{word}"
    recorded = _poll(ctx, lambda: awslambda.list_tags(Resource=icpt_arn)["Tags"],
                     lambda t: tag_key in t, f"tag {tag_key} on the interceptor function")
    assert recorded[tag_key] == digest, (
        f"the interceptor recorded digest {recorded[tag_key]!r}, the caller saw {digest!r}"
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


def _make_function(ctx, iam, awslambda, logs, prefix, source, *, self_tag):
    """A function running ``source``; with ``self_tag`` its role may tag only the function itself."""
    fn_name = ctx.unique_name(prefix)
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    role = ctx.unique_name("sim2real-xsvc-fnrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if self_tag:
        iam.put_role_policy(RoleName=role, PolicyName="self-tag", PolicyDocument=json.dumps({
            "Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "lambda:TagResource", "Resource": fn_arn}]}))
        ctx.on_cleanup(_teardown(
            lambda n=role: iam.delete_role_policy(RoleName=n, PolicyName="self-tag"),
            "NoSuchEntity"))

    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("code.py", source)
    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn_name}": _reap_log_group(logs, g))

    def attempt():
        try:
            return awslambda.create_function(
                FunctionName=fn_name, Runtime=_RUNTIME, Role=role_arn, Handler="code.handler",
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
    return fn_arn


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
