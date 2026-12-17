"""gateway-mantle-connector-routes-chat-completions-to-bedrock."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-mantle-connector-routes-chat-completions-to-bedrock"
GROUP = "gateway-inference-targets"
SERVICES = ["bedrock", "bedrock-agentcore"]

# Bedrock names the model by its foundation-model id; Mantle serves it under its own id.
_FOUNDATION = "openai.gpt-oss-20b-1:0"
_MANTLE = "openai.gpt-oss-20b"
_PROMPT = "Reply with the single word: ready."
_SETTLING = ("CREATING", "UPDATING", "SYNCHRONIZING")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A bedrock-mantle connector target authorized by the gateway's IAM role lists a Bedrock model under
    the target's name, owned by the system, and answers its plain, target-qualified and prefix-stripped
    ids alike: from the target-stripped Mantle model, with content, counting the same prompt tokens.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-inference-connector.html
    """
    bedrock = ctx.client("bedrock")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")

    found = bedrock.get_foundation_model(modelIdentifier=_FOUNDATION)["modelDetails"]
    assert found["modelId"] == _FOUNDATION, f"Bedrock returned model {found['modelId']!r}"
    assert found["modelLifecycle"]["status"] == "ACTIVE", (
        f"the model's lifecycle is {found['modelLifecycle']!r}, expected ACTIVE"
    )
    partition = found["modelArn"].split(":")[1]

    role_arn = _gateway_role(ctx, iam, partition)
    gateway_id, host = _ready_gateway(ctx, control, role_arn)
    target = ctx.unique_name("mantle-")[:40]
    target_id = _ready_target(ctx, control, gateway_id, target)

    listed = control.list_gateway_targets(gatewayIdentifier=gateway_id)["items"]
    assert [t["targetId"] for t in listed] == [target_id], (
        f"ListGatewayTargets names {[t['targetId'] for t in listed]!r}, expected only the new target"
    )

    signer = _signer(ctx)
    models = _call(ctx, signer, host, "GET", "/inference/v1/models")
    assert models.status_code == 200, f"/v1/models answered {models.status_code}: {models.text[:300]!r}"
    entries = {m["id"]: m for m in models.json()["data"]}
    qualified = f"{target}/{_MANTLE}"
    assert qualified in entries, f"the gateway lists {len(entries)} models and not {qualified!r}"
    outside = sorted(i for i in entries if not i.startswith(f"{target}/"))
    assert outside == [], f"model ids not under the only target: {outside[:3]!r}"
    assert entries[qualified]["owned_by"] == "system", (
        f"{qualified!r} is owned_by {entries[qualified]['owned_by']!r}, expected 'system'"
    )

    plain = _complete(ctx, signer, host, _MANTLE)
    by_target = _complete(ctx, signer, host, qualified)
    stripped = _complete(ctx, signer, host, _MANTLE.split(".", 1)[1])
    counts = {name: r["usage"]["prompt_tokens"] for name, r in
              (("plain", plain), ("qualified", by_target), ("stripped", stripped))}
    assert counts["plain"] > 0, f"the plain id counted {counts['plain']!r} prompt tokens"
    assert len(set(counts.values())) == 1, f"one prompt was counted differently per id: {counts!r}"


def _gateway_role(ctx, iam, partition):
    """A role the gateway assumes, allowed Mantle model discovery and inference in this account."""
    name = ctx.unique_name("sim2real-xsvc-mantle-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }, {
        # The account may assume it too, so the check sees the trust take effect before the target.
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    project = f"arn:{partition}:bedrock-mantle:{ctx.region}:{ctx.account}:project/*"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["bedrock-mantle:Get*", "bedrock-mantle:List*"], "Resource": "*"},
        {"Effect": "Allow", "Action": "bedrock-mantle:CreateInference", "Resource": project},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="mantle", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="mantle"), "NoSuchEntity"
    ))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), arn
    _assumable(ctx, arn)
    return arn


def _assumable(ctx, arn):
    """Assume the new role until IAM serves its trust, so the gateway's first assume succeeds."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            sts.assume_role(RoleArn=arn, RoleSessionName="sim2real-trust", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    # The first success can land before every IAM endpoint holds the trust.
    time.sleep(10)  # fixed-wait: IAM exposes no propagation state to poll


def _ready_gateway(ctx, control, role_arn):
    """An IAM-authorized gateway; returns its id and its published host as the target serves it."""
    name = ctx.unique_name("sim2real-xsvc-gw-")[:48].rstrip("-")
    made = _retry_role(lambda: control.create_gateway(
        name=name, roleArn=role_arn, protocolType="MCP",
        authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    ))
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda: _remove(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id),
                                   lambda: control.delete_gateway(gatewayIdentifier=gateway_id)))
    assert re.fullmatch(re.escape(name.lower()) + r"-[0-9a-z]{10}", gateway_id), (
        f"the gateway id ({len(gateway_id)} characters) is not the sent name plus a ten-character suffix"
    )
    published = urlparse(made["gatewayUrl"])
    labels = (published.hostname or "").split(".")
    assert (published.scheme, published.path) == ("https", "/mcp") and len(labels) > 5 and (
        labels[:4] == [gateway_id, "gateway", "bedrock-agentcore", ctx.region]
    ), f"the gateway URL ({len(made['gatewayUrl'])} characters) is not https://<id>.gateway.bedrock-agentcore.<region>.<domain>/mcp"
    got = _settle(ctx, lambda: control.get_gateway(gatewayIdentifier=gateway_id), "the gateway")
    assert got["status"] == "READY", f"the gateway ended {got['status']!r}: {got.get('statusReasons')!r}"
    return gateway_id, ctx.endpoint_url(made["gatewayUrl"])


def _ready_target(ctx, control, gateway_id, name):
    """A bedrock-mantle connector target signing with the gateway's role, settled READY."""
    made = _retry_role(lambda: control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=name,
        targetConfiguration={"inference": {"connector": {"source": {"connectorId": "bedrock-mantle"}}}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    ))
    target_id = made["targetId"]
    ctx.on_cleanup(lambda: _remove(
        ctx, lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
    ))
    assert re.fullmatch(r"[0-9A-Z]{10}", target_id), f"target id {target_id!r} is not ten characters"
    got = _settle(ctx, lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
                  "the target")
    assert got["status"] == "READY", f"the target ended {got['status']!r}: {got.get('statusReasons')!r}"
    source = got["targetConfiguration"]["inference"]["connector"]["source"]
    assert source["connectorId"] == "bedrock-mantle", f"the target reads back connector {source!r}"
    providers = [c["credentialProviderType"] for c in got["credentialProviderConfigurations"]]
    assert providers == ["GATEWAY_IAM_ROLE"], f"the target reads back credential providers {providers!r}"
    return target_id


def _complete(ctx, signer, host, model):
    """One chat completion through the gateway; retried only while the role's grant propagates."""
    body = {"model": model, "messages": [{"role": "user", "content": _PROMPT}], "max_tokens": 200}
    wait = 2.0
    for attempt in range(8):
        resp = _call(ctx, signer, host, "POST", "/inference/v1/chat/completions", body)
        if resp.status_code != 403 or attempt == 7:
            break
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    assert resp.status_code == 200, f"chat completion for {model!r} answered {resp.status_code}: {resp.text[:400]!r}"
    answer = resp.json()
    assert answer["object"] == "chat.completion", f"{model!r} answered object {answer.get('object')!r}"
    assert answer["model"] == _MANTLE, (
        f"{model!r} was answered by model {answer.get('model')!r}, expected the target-stripped {_MANTLE!r}"
    )
    choice = answer["choices"][0]
    assert choice["message"]["role"] == "assistant", f"{model!r} replied as {choice['message']!r}"
    assert (choice["message"].get("content") or "").strip(), f"{model!r} replied with no content"
    return answer


def _signer(ctx):
    env = ctx.subprocess_env()
    return SigV4Auth(Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                                 env.get("AWS_SESSION_TOKEN")), "bedrock-agentcore", ctx.region)


def _call(ctx, signer, host, method, path, body=None):
    """A SigV4-signed request to a path on the gateway's published host."""
    base = urlparse(host)
    url = f"{base.scheme}://{base.netloc}{path}"
    data = None if body is None else json.dumps(body)
    req = AWSRequest(method=method, url=url, data=data, headers={"Content-Type": "application/json"})
    signer.add_auth(req)
    return requests.request(method, url, data=data, headers=dict(req.headers.items()),
                            verify=ctx.http_verify, timeout=90)


def _retry_role(create):
    """Run a create until the gateway role it names is assumable; IAM reports no propagation."""
    for attempt in range(10):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err.get("Message", "").lower() or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))


def _settle(ctx, read, what):
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(20.0, min(240.0, left - 90.0)))
    got = read()
    while got["status"] in _SETTLING:
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {got['status']!r}")
        time.sleep(2)
        got = read()
    return got


def _remove(ctx, read, delete):
    """Delete once settled, then wait until the read answers not found; anything else raises."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(30.0, left - 5.0))
    asked = False
    while time.monotonic() < deadline:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in _SETTLING + ("DELETING",):
            try:
                delete()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        time.sleep(2)
    raise AssertionError("the resource was still present when its delete budget ran out")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
