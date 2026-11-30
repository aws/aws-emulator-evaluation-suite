"""gateway-lambda-tool-name-context-joins-target-and-tool."""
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

CHECK = "gateway-lambda-tool-name-context-joins-target-and-tool"
GROUP = "gateway-lambda-target"
SERVICES = ["bedrock-agentcore", "lambda"]

_PROTOCOL = "2025-03-26"
_TOOLS = ("alphaLookup", "betaLookup")

# The function reports which tool name the invocation context carried, plus the caller's nonce.
_ECHO_SOURCE = """
import json


def echo(event, context):
    custom = {}
    if context.client_context is not None and context.client_context.custom:
        custom = context.client_context.custom
    return {"seen": custom.get("bedrockAgentCoreToolName"), "nonce": event.get("nonce")}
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


def _signed_rpc(ctx, url: str, creds, method: str, params: dict) -> dict:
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
    text = resp.data.decode("utf-8", "replace")
    assert resp.status == 200, f"{method} answered HTTP {resp.status}: {text[:300]!r}"
    text = text.strip()
    if not text.startswith("{"):
        frames = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
        assert frames, f"{method} answer is neither JSON nor SSE: {text[:300]!r}"
        text = frames[-1]
    return json.loads(text)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A gateway tools/call on a Lambda target passes the function bedrockAgentCoreToolName in its
    client context as the target name, "___", then the tool called, for each tool of the target.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ctl = ctx.client("bedrock-agentcore-control")
    signer_client = ctx.client("bedrock-agentcore")

    fn_role = ctx.unique_name("sim2real-xsvc-tnfn-")[:64]
    gw_role = ctx.unique_name("sim2real-xsvc-tngw-")[:64]
    fn = ctx.unique_name("sim2real-xsvc-tnecho-")[:64]

    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("echo.py", _ECHO_SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    def _make_function():
        try:
            return lam.create_function(
                FunctionName=fn,
                Runtime="python3.13",
                Role=fn_role_arn,
                Handler="echo.echo",
                Code={"ZipFile": archive.getvalue()},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]:
                return None
            raise

    fn_arn = _await(ctx, _make_function, lambda a: a is not None, "role never assumable", 90)
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=_trust("bedrock-agentcore.amazonaws.com", ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="invoke-echo",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="invoke-echo"),
            "NoSuchEntity",
        )
    )

    gw_name = ("sim2real-tn-" + uuid.uuid4().hex)[:48]
    gateway = ctl.create_gateway(
        name=gw_name,
        roleArn=gw_role_arn,
        protocolType="MCP",
        authorizerType="AWS_IAM",
        tags={"sim2real": CHECK},
    )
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

    target_name = "tn" + uuid.uuid4().hex[:12]
    schema = {
        "type": "object",
        "properties": {"nonce": {"type": "string", "description": "An opaque token."}},
        "required": ["nonce"],
    }
    tools = [
        {"name": t, "description": f"Echo the {t} invocation context.", "inputSchema": schema}
        for t in _TOOLS
    ]

    def _make_target():
        try:
            return ctl.create_gateway_target(
                gatewayIdentifier=gateway_id,
                name=target_name,
                targetConfiguration={
                    "mcp": {"lambda": {"lambdaArn": fn_arn, "toolSchema": {"inlinePayload": tools}}}
                },
                credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
            )["targetId"]
        except ClientError as exc:
            err = exc.response["Error"]
            # A fresh role and its inline grant can still be invisible to the gateway's check.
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

    listed = _signed_rpc(ctx, url, creds, "tools/list", {})
    names = sorted(t["name"] for t in listed.get("result", {}).get("tools", []))
    want_names = sorted(f"{target_name}___{t}" for t in _TOOLS)
    assert [n for n in names if n.startswith(target_name)] == want_names, (
        f"tools/list advertised {names!r}, expected the target's tools {want_names!r}"
    )

    for tool in _TOOLS:
        nonce = uuid.uuid4().hex
        qualified = f"{target_name}___{tool}"
        answer = _signed_rpc(
            ctx, url, creds, "tools/call", {"name": qualified, "arguments": {"nonce": nonce}}
        )
        result = answer.get("result")
        assert result is not None and not result.get("isError"), (
            f"tools/call {qualified!r} did not succeed: {answer!r}"
        )
        texts = [c.get("text") for c in result.get("content", []) if c.get("type") == "text"]
        assert len(texts) == 1, f"tools/call {qualified!r} returned content {result!r}"
        echoed = json.loads(texts[0])
        assert echoed.get("nonce") == nonce, (
            f"the function saw arguments {echoed!r}, not the nonce {nonce!r} that was sent"
        )
        assert echoed.get("seen") == qualified, (
            f"the function's client context named tool {echoed.get('seen')!r}, "
            f"expected {qualified!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
