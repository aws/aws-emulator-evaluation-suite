"""kb-connector-retrieve-schema-exposes-only-query-text."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kb-connector-retrieve-schema-exposes-only-query-text"
GROUP = "cross-service"
SERVICES = ["bedrock-agent", "bedrock-agentcore"]

PLAIN = "plainkb"
TUNED = "tunedkb"


def _ignore_missing(undo, *codes):
    """Run ``undo``; a ClientError other than the resource's own not-found codes raises."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _until(read, ok, what, budget_s=300.0, cap_s=2.0):
    """Poll ``read`` until ``ok`` holds, backing off from 2 s to ``cap_s``; raise quoting the
    last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, cap_s)


def _gone_or(read, code):
    """``read()``, or ``None`` once it answers ``code``."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return None
        raise


def _make_role(ctx, iam, principal, source_arn):
    name = ctx.unique_name("sim2real-xsvc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                      "ArnLike": {"aws:SourceArn": source_arn}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


class _Gateway:
    """MCP JSON-RPC to the gateway endpoint, signed for bedrock-agentcore."""

    def __init__(self, ctx, client, url):
        base = ctx.endpoint_url(url).rstrip("/")
        self.url = base if urlsplit(base).path.endswith("/mcp") else f"{base}/mcp"
        self.keys = client._request_signer._credentials.get_frozen_credentials()
        self.region = ctx.region
        self.verify = ctx.http_verify
        self.n = 0

    def rpc(self, method, params):
        self.n += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        signed = AWSRequest(method="POST", url=self.url, data=payload, headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        })
        SigV4Auth(self.keys, "bedrock-agentcore", self.region).add_auth(signed)
        resp = requests.post(self.url, data=payload.encode(), headers=dict(signed.headers.items()),
                             verify=self.verify, timeout=60)
        assert resp.status_code == 200, f"{method}: HTTP {resp.status_code} {resp.text[:300]!r}"
        body = resp.text.strip()
        if not body.startswith("{"):
            events = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
            assert events, f"{method}: unreadable body {body[:300]!r}"
            body = events[-1]
        return json.loads(body)


def _create_target(control, gw_id, name, configuration):
    for attempt in range(10):
        try:
            return control.create_gateway_target(
                gatewayIdentifier=gw_id, name=name,
                targetConfiguration={"mcp": {"connector": {
                    "source": {"connectorId": "bedrock-knowledge-bases"},
                    "configurations": [configuration]}}},
                credentialProviderConfigurations=[
                    {"credentialProviderType": "GATEWAY_IAM_ROLE"}])["targetId"]
        except ClientError as exc:
            # The gateway cannot assume its new role until IAM has propagated it.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "AssumeRole" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _drop_target(control, gw_id, target_id):
    _ignore_missing(lambda: control.delete_gateway_target(
        gatewayIdentifier=gw_id, targetId=target_id), "ResourceNotFoundException")()
    _until(lambda: _gone_or(lambda: control.get_gateway_target(
        gatewayIdentifier=gw_id, targetId=target_id)["status"], "ResourceNotFoundException"),
        lambda s: s is None, "target deletion", budget_s=180.0)


def _add_target(ctx, control, gw_id, name, configuration):
    """A READY connector target; one the gateway validated before its role propagated is
    deleted and created again (bounded)."""
    for attempt in range(6):
        target_id = _create_target(control, gw_id, name, configuration)
        ctx.on_cleanup(lambda tid=target_id: _drop_target(control, gw_id, tid))
        got = _until(
            lambda: control.get_gateway_target(gatewayIdentifier=gw_id, targetId=target_id),
            lambda t: t["status"] not in ("CREATING", "UPDATING", "SYNCHRONIZING"),
            f"target {name} status")
        reasons = " ".join(got.get("statusReasons") or [])
        if got["status"] != "FAILED" or "AssumeRole" not in reasons or attempt == 5:
            break
        _drop_target(control, gw_id, target_id)
        time.sleep(min(2 ** (attempt + 2), 30))
    assert got["status"] == "READY", (
        f"target {name} settled at {got['status']!r} ({got.get('statusReasons')!r})")
    return target_id


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """By default the gateway's Retrieve tool for a managed knowledge base lets the agent set only
    retrievalQuery.text; a parameter override is what adds another field to the schema.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-connector-managed-kb.html
    """
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    _, kb_role_arn = _make_role(
        ctx, iam, "bedrock.amazonaws.com",
        f"arn:{partition}:bedrock:{ctx.region}:{ctx.account}:knowledge-base/*")
    gw_role, gw_role_arn = _make_role(
        ctx, iam, "bedrock-agentcore.amazonaws.com",
        f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:*")

    for attempt in range(10):
        try:
            kb = agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-xsvc-"), roleArn=kb_role_arn,
                knowledgeBaseConfiguration={"type": "MANAGED", "managedKnowledgeBaseConfiguration": {
                    "embeddingModelType": "MANAGED"}},
                tags={"sim2real": CHECK})["knowledgeBase"]
            break
        except ClientError as exc:
            # The new role is not yet assumable by Amazon Bedrock.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    kb_id = kb["knowledgeBaseId"]

    def _drop_kb():
        _ignore_missing(lambda: agent.delete_knowledge_base(knowledgeBaseId=kb_id),
                        "ResourceNotFoundException")()
        _until(lambda: _gone_or(lambda: agent.get_knowledge_base(
            knowledgeBaseId=kb_id)["knowledgeBase"]["status"], "ResourceNotFoundException"),
            lambda s: s is None, "knowledge base deletion", budget_s=360.0, cap_s=15.0)
    ctx.on_cleanup(_drop_kb)
    state = _until(lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
                   lambda k: k["status"] not in ("CREATING", "UPDATING"), "knowledge base status")
    assert state["status"] == "ACTIVE", (
        f"knowledge base settled at {state['status']!r} ({state.get('failureReasons')!r})")

    iam.put_role_policy(RoleName=gw_role, PolicyName="retrieval", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["bedrock:GetKnowledgeBase", "bedrock:Retrieve"],
            "Resource": kb["knowledgeBaseArn"]}]}))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="retrieval"), "NoSuchEntity"))

    gw = control.create_gateway(
        name=ctx.unique_name("sim2real-xsvc-"), roleArn=gw_role_arn, protocolType="MCP",
        authorizerType="AWS_IAM", tags={"sim2real": CHECK})
    gw_id = gw["gatewayId"]

    def _drop_gateway():
        _ignore_missing(lambda: control.delete_gateway(gatewayIdentifier=gw_id),
                        "ResourceNotFoundException")()
        _until(lambda: _gone_or(lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
                                "ResourceNotFoundException"),
               lambda s: s is None, "gateway deletion", budget_s=180.0)
    ctx.on_cleanup(_drop_gateway)
    state = _until(lambda: control.get_gateway(gatewayIdentifier=gw_id)["status"],
                   lambda s: s not in ("CREATING", "UPDATING"), "gateway status")
    assert state == "READY", f"gateway settled at {state!r}, expected READY"

    _add_target(ctx, control, gw_id, PLAIN, {
        "name": "Retrieve", "parameterValues": {"knowledgeBaseId": kb_id}})
    _add_target(ctx, control, gw_id, TUNED, {
        "name": "Retrieve", "parameterValues": {"knowledgeBaseId": kb_id},
        "parameterOverrides": [
            {"path": "$.retrievalConfiguration.managedSearchConfiguration.numberOfResults",
             "visible": True, "description": "How many passages to return"}]})

    mcp = _Gateway(ctx, data, gw["gatewayUrl"])
    listed = _until(lambda: {t["name"]: t for t in mcp.rpc("tools/list", {})["result"]["tools"]},
                    lambda t: {f"{PLAIN}___Retrieve", f"{TUNED}___Retrieve"} <= set(t),
                    "listed tools", budget_s=120.0)
    plain = listed[f"{PLAIN}___Retrieve"]["inputSchema"]
    assert sorted(plain["properties"]) == ["retrievalQuery"], (
        f"default Retrieve schema fields: {sorted(plain['properties'])!r}")
    assert sorted(plain["properties"]["retrievalQuery"]["properties"]) == ["text"], (
        f"default retrievalQuery fields: {plain['properties']['retrievalQuery']!r}")
    assert plain["properties"]["retrievalQuery"]["properties"]["text"]["type"] == "string", (
        f"retrievalQuery.text is not a string field: {plain['properties']['retrievalQuery']!r}")
    assert plain.get("required") == ["retrievalQuery"], f"required: {plain.get('required')!r}"

    tuned = listed[f"{TUNED}___Retrieve"]["inputSchema"]["properties"]
    assert sorted(tuned) == ["retrievalConfiguration", "retrievalQuery"], (
        f"overridden Retrieve schema fields: {sorted(tuned)!r}")
    search = tuned["retrievalConfiguration"]["properties"]
    assert sorted(search) == ["managedSearchConfiguration"], f"retrievalConfiguration: {search!r}"
    exposed = search["managedSearchConfiguration"]["properties"]
    assert exposed == {"numberOfResults": {"description": "How many passages to return",
                                           "type": "integer"}}, (
        f"only the overridden numberOfResults should be exposed: {exposed!r}")

    answer = mcp.rpc("tools/call", {"name": f"{PLAIN}___Retrieve", "arguments": {
        "retrievalQuery": {"text": "office hours"}}})
    result = answer["result"]
    assert result.get("isError") is False, f"Retrieve through the plain target failed: {result!r}"
    assert json.loads(result["content"][0]["text"]) == {"retrievalResults": []}, (
        f"a knowledge base with no data source should return no passages: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
