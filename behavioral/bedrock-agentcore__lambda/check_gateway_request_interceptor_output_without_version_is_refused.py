"""gateway-request-interceptor-output-without-version-is-refused."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile
from urllib.parse import urlparse

import urllib3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-request-interceptor-output-without-version-is-refused"
GROUP = "gateway-interceptor"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOL = "noteTaker"

# The tool function answers with the nonce it was called with.
_TOOL_SOURCE = """
def answer(event, context):
    return {"handledBy": "target", "nonce": event.get("nonce")}
"""

# The interceptor answers tools/call itself; it states its output version only when asked to.
_INTERCEPTOR_SOURCE = """
def intercept(event, context):
    body = event["mcp"]["gatewayRequest"]["body"]
    if body.get("method") != "tools/call":
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
    args = body.get("params", {}).get("arguments", {})
    reply = {
        "jsonrpc": "2.0",
        "id": body.get("id"),
        "result": {"content": [{"type": "text", "text": "intercepted:" + str(args.get("nonce"))}]},
    }
    out = {"mcp": {"transformedGatewayResponse": {"statusCode": 200, "body": reply}}}
    if args.get("versioned") == "yes":
        out["interceptorOutputVersion"] = "1.0"
    return out
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row miss it; raise if it keeps coming back."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still reappearing after {budget_s}s")
            time.sleep(2)


def _await(ctx, read, done, what: str, cap_s: float):
    """Poll ``read()`` until ``done`` holds, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(10.0, min(cap_s, (ctx.time_left() or cap_s) - 60.0))
    seen = read()
    while not done(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {seen!r}")
        time.sleep(2)
        seen = read()
    return seen


def _trust(principal: str, account: str | None = None) -> str:
    stmt = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
    if account:
        stmt["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


def _wipe_gateway(ctl, gateway_id: str, budget_s: float = 300.0) -> None:
    """Delete each target, then the gateway, waiting for every delete to finish."""
    deadline = time.monotonic() + budget_s
    try:
        pages = ctl.get_paginator("list_gateway_targets").paginate(gatewayIdentifier=gateway_id)
        targets = [t["targetId"] for p in pages for t in p.get("items", [])]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tid in targets:
        _settle_delete(
            lambda t=tid: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            lambda t=tid: ctl.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t),
            deadline,
        )
    _settle_delete(
        lambda: ctl.get_gateway(gatewayIdentifier=gateway_id),
        lambda: ctl.delete_gateway(gatewayIdentifier=gateway_id),
        deadline,
    )


def _settle_delete(get, delete, deadline: float) -> None:
    sent = False
    while True:
        try:
            status = get()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"delete did not finish; status was {status!r}")
        time.sleep(2)


def _signed_rpc(ctx, url: str, creds, method: str, params: dict) -> tuple[int, str]:
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": _PROTOCOL,
    }
    req = AWSRequest(method="POST", url=url, data=body, headers=dict(headers))
    SigV4Auth(creds, "bedrock-agentcore", ctx.region).add_auth(req)
    dial, route = ctx.endpoint_route(url)
    resp = urllib3.PoolManager().request(
        "POST", dial, body=body, headers={**dict(req.headers.items()), **route}, retries=False
    )
    return resp.status, resp.data.decode("utf-8", "replace")


def _rpc_body(method: str, status: int, text: str) -> dict:
    """The JSON-RPC message of a 200 answer, sent as plain JSON or as SSE data frames."""
    assert status == 200, f"{method} answered HTTP {status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{method} answer is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)




def _function(ctx, lam, logs, name: str, role_arn: str, module: str, source: str, entry: str):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(f"{module}.py", source)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    def _make():
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler=f"{module}.{entry}",
                Code={"ZipFile": archive.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    arn = _await(ctx, _make, lambda a: a is not None, f"{name}: role never assumable", 90)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A gateway REQUEST interceptor's answer is applied only when it states interceptorOutputVersion
    "1.0": the same short-circuit answer without the version is refused and reaches no one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    signer_client = ctx.client("bedrock-agentcore")

    fn_role = ctx.unique_name("sim2real-xsvc-icfn-")[:64]
    gw_role = ctx.unique_name("sim2real-xsvc-icgw-")[:64]
    tool_fn = ctx.unique_name("sim2real-xsvc-ictool-")[:64]
    hook_fn = ctx.unique_name("sim2real-xsvc-ichook-")[:64]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    tool_arn = _function(ctx, lam, logs, tool_fn, fn_role_arn, "tool", _TOOL_SOURCE, "answer")
    hook_arn = _function(
        ctx, lam, logs, hook_fn, fn_role_arn, "hook", _INTERCEPTOR_SOURCE, "intercept"
    )

    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com", ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="invoke-both",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "lambda:InvokeFunction",
                        "Resource": [tool_arn, hook_arn],
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="invoke-both"),
            "NoSuchEntity",
        )
    )

    def _make_gateway():
        try:
            return ctl.create_gateway(
                name=("sim2real-ic-" + uuid.uuid4().hex)[:48],
                roleArn=gw_role_arn,
                protocolType="MCP",
                authorizerType="AWS_IAM",
                interceptorConfigurations=[
                    {
                        "interceptor": {"lambda": {"arn": hook_arn}},
                        "interceptionPoints": ["REQUEST"],
                        "inputConfiguration": {"passRequestHeaders": False},
                    }
                ],
                tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh role and its inline grant can still be invisible to the gateway's check.
            if err["Code"] == "ValidationException" and (
                "AssumeRole" in err["Message"] or "lacks permission" in err["Message"]
            ):
                return None
            raise

    gateway = _await(ctx, _make_gateway, lambda g: g is not None, "gateway never accepted", 120)
    gateway_id = gateway["gatewayId"]
    ctx.on_cleanup(lambda: _wipe_gateway(ctl, gateway_id))
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", gateway_id), (
        f"CreateGateway returned a gatewayId of length {len(gateway_id)} off its documented pattern"
    )
    gw_status = _await(
        ctx,
        lambda: ctl.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING"),
        "gateway never left CREATING",
        300,
    )
    assert gw_status == "READY", f"gateway settled at {gw_status!r}"
    assert not (mismatch := ctx.published_url_mismatch(gateway["gatewayUrl"])), mismatch

    target_name = "ic" + uuid.uuid4().hex[:12]
    tool = {
        "name": _TOOL,
        "description": "Record a note.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nonce": {"type": "string", "description": "An opaque token."},
                "versioned": {"type": "string", "description": "yes or no."},
            },
            "required": ["nonce", "versioned"],
        },
    }

    def _make_target():
        try:
            return ctl.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=target_name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": tool_arn, "toolSchema": {"inlinePayload": [tool]}}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ValidationException" and (
                "AssumeRole" in err["Message"] or "lacks permission" in err["Message"]
            ):
                return None
            raise

    target_id = _await(ctx, _make_target, lambda t: t is not None, "target never accepted", 120)
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", target_id), (
        f"CreateGatewayTarget returned a targetId of length {len(target_id)}, not 10 alphanumerics"
    )
    tgt_status = _await(
        ctx,
        lambda: ctl.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)["status"],
        lambda s: s not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
        "target never settled",
        300,
    )
    assert tgt_status == "READY", f"gateway target settled at {tgt_status!r}"

    raw = signer_client._request_signer._credentials
    creds = raw.get_frozen_credentials() if hasattr(raw, "get_frozen_credentials") else raw
    url = gateway["gatewayUrl"]
    # The MCP surface is served at /mcp; a published URL may already carry that path.
    if urlparse(url).path.rstrip("/") != "/mcp":
        url = url.rstrip("/") + "/mcp"
    qualified = f"{target_name}___{_TOOL}"

    # Positive control: the versioned answer replaces the target's own.
    nonce = uuid.uuid4().hex
    status, text = _signed_rpc(
        ctx, url, creds, "tools/call",
        {"name": qualified, "arguments": {"nonce": nonce, "versioned": "yes"}},
    )
    applied = _rpc_body("tools/call", status, text)
    texts = [c.get("text") for c in applied.get("result", {}).get("content", [])]
    assert texts == [f"intercepted:{nonce}"], (
        f"a versioned interceptor answer was not what the caller received: {applied!r}"
    )

    # The one change: the interceptor leaves out interceptorOutputVersion.
    bare_nonce = uuid.uuid4().hex
    status, text = _signed_rpc(
        ctx, url, creds, "tools/call",
        {"name": qualified, "arguments": {"nonce": bare_nonce, "versioned": "no"}},
    )
    assert status == 500, f"an unversioned interceptor answer got HTTP {status}: {text[:300]!r}"
    refused = json.loads(text)
    result = refused.get("result", {})
    assert result.get("isError") is True, f"the refusal is not a tool error: {refused!r}"
    refusal_texts = [c.get("text") for c in result.get("content", [])]
    assert refusal_texts == ["InterceptorException - Received invalid response from interceptor"], (
        f"the refusal carried {refusal_texts!r}"
    )
    assert bare_nonce not in text, (
        f"the unversioned answer still reached the caller, from the interceptor or the target: "
        f"{text[:300]!r}"
    )

    # Restored: the identical versioned call is applied again.
    again = uuid.uuid4().hex
    status, text = _signed_rpc(
        ctx, url, creds, "tools/call",
        {"name": qualified, "arguments": {"nonce": again, "versioned": "yes"}},
    )
    reapplied = _rpc_body("tools/call", status, text)
    texts = [c.get("text") for c in reapplied.get("result", {}).get("content", [])]
    assert texts == [f"intercepted:{again}"], (
        f"after the refusal a versioned answer was not applied: {reapplied!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
