"""policy-generation-asset-becomes-active-policy."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-generation-asset-becomes-active-policy"
GROUP = "state-machine"
SERVICES = ["bedrock-agentcore-control"]

_GENERATION_BUDGET_S = 600
_READY_BUDGET_S = 240
_GONE_BUDGET_S = 180

_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$")
_ENGINE_GONE = re.compile(r"Policy engine with ID [A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10} not found")
_TOOL = "get_forecast"
_HANDLER = "def handler(event, context):\n    return {'forecast': 'clear'}\n"


def _poll(read, done, *, budget_s, what):
    """Read until ``done(value)``; back off from 2 s and raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} did not converge in {budget_s:.0f}s; last={value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _bounded(ctx, budget_s):
    left = ctx.time_left()
    return budget_s if left is None else max(30.0, min(budget_s, left - 60.0))


def _gone(read, not_found, *, budget_s, what):
    """Poll ``read`` until it raises ``not_found``; any other error raises."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            last = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} still readable after {budget_s:.0f}s: {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _while_role_propagates(call):
    """Retry ``call`` while AgentCore cannot yet assume a role created moments ago."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "AssumeRole" not in msg:
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))


def _ident(ctx, prefix):
    return ctx.unique_name(prefix).replace("-", "_")[:40]


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _role(ctx, iam, service, inline=None):
    name = ctx.unique_name("sim2real-acpg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
            )
        )
    return arn


def _create_function(ctx, lam, role_arn):
    name = ctx.unique_name("sim2real-acpg-fn-")
    code = _zip()
    for attempt in range(8):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": code},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new execution role takes a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    return arn


def _delete_gateway(control, gateway_id):
    targets = control.list_gateway_targets(gatewayIdentifier=gateway_id).get("items", [])
    for t in targets:
        control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=t["targetId"])
    for t in targets:
        _gone(
            lambda tid=t["targetId"]: control.get_gateway_target(
                gatewayIdentifier=gateway_id, targetId=tid
            ),
            "ResourceNotFoundException",
            budget_s=_GONE_BUDGET_S,
            what="gateway target",
        )
    control.delete_gateway(gatewayIdentifier=gateway_id)
    _gone(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        "ResourceNotFoundException",
        budget_s=_GONE_BUDGET_S,
        what="gateway",
    )


def _delete_engine(control, engine_id):
    control.delete_policy_engine(policyEngineId=engine_id)
    _gone(
        lambda: control.get_policy_engine(policyEngineId=engine_id),
        "ResourceNotFoundException",
        budget_s=_GONE_BUDGET_S,
        what="policy engine",
    )


def _delete_policy(control, engine_id, policy_id):
    control.delete_policy(policyEngineId=engine_id, policyId=policy_id)
    _gone(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
        "ResourceNotFoundException",
        budget_s=_GONE_BUDGET_S,
        what="policy",
    )


def _all_generations(control, engine_id):
    out, token = [], None
    while True:
        kw = {"policyEngineId": engine_id}
        if token:
            kw["nextToken"] = token
        page = control.list_policy_generations(**kw)
        out += page["policyGenerations"]
        token = page.get("nextToken")
        if not token:
            return out


def _all_assets(control, engine_id, generation_id):
    out, token = [], None
    while True:
        kw = {"policyEngineId": engine_id, "policyGenerationId": generation_id}
        if token:
            kw["nextToken"] = token
        page = control.list_policy_generation_assets(**kw)
        out += page.get("policyGenerationAssets", [])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A natural-language request against a gateway's tools reaches GENERATED, is listed under its
    engine, and one of its assets becomes an ACTIVE policy carrying the generated statement; the
    generation goes away with its engine.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com")
    fn_arn = _create_function(ctx, lam, fn_role)
    gw_role = _role(
        ctx,
        iam,
        "bedrock-agentcore.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
            ],
        },
    )

    gw_name, gw_token = ctx.unique_name("sim2real-acpg-gw-"), str(uuid.uuid4())
    gw = _while_role_propagates(
        lambda: control.create_gateway(
            name=gw_name,
            roleArn=gw_role,
            protocolType="MCP",
            authorizerType="AWS_IAM",
            clientToken=gw_token,
            tags={"sim2real": CHECK},
        )
    )
    gateway_id, gateway_arn = gw["gatewayId"], gw["gatewayArn"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_gateway(control, gateway_id), "ResourceNotFoundException")
    )
    _poll(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda s: s in ("READY", "FAILED"),
        budget_s=_bounded(ctx, _READY_BUDGET_S),
        what="gateway",
    )

    token, target_name = str(uuid.uuid4()), ctx.unique_name("sim2real-acpg-tgt-")
    target = _while_role_propagates(lambda: control.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        clientToken=token,
        targetConfiguration={
            "mcp": {
                "lambda": {
                    "lambdaArn": fn_arn,
                    "toolSchema": {
                        "inlinePayload": [
                            {
                                "name": _TOOL,
                                "description": "Returns the weather forecast for a city.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"city": {"type": "string"}},
                                    "required": ["city"],
                                },
                            }
                        ]
                    },
                }
            }
        },
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    ))
    target_status = _poll(
        lambda: control.get_gateway_target(
            gatewayIdentifier=gateway_id, targetId=target["targetId"]
        )["status"],
        lambda s: s in ("READY", "FAILED"),
        budget_s=_bounded(ctx, _READY_BUDGET_S),
        what="gateway target",
    )
    assert target_status == "READY", f"gateway target ended {target_status!r}, expected READY"

    engine = control.create_policy_engine(
        name=_ident(ctx, "sim2real_acpg_eng_"), clientToken=str(uuid.uuid4())
    )
    engine_id = engine["policyEngineId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_engine(control, engine_id), "ResourceNotFoundException")
    )
    engine_status = _poll(
        lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        budget_s=_bounded(ctx, _READY_BUDGET_S),
        what="policy engine",
    )
    assert engine_status == "ACTIVE", f"policy engine ended {engine_status!r}, expected ACTIVE"

    gen_name = _ident(ctx, "sim2real_acpg_gen_")
    started = control.start_policy_generation(
        policyEngineId=engine_id,
        name=gen_name,
        resource={"arn": gateway_arn},
        content={"rawText": f"Allow every caller to use the {_TOOL} tool."},
        clientToken=str(uuid.uuid4()),
    )
    generation_id = started["policyGenerationId"]
    assert _ID.match(generation_id), f"policyGenerationId has the wrong shape: {generation_id!r}"
    assert started["policyEngineId"] == engine_id, (
        f"start echoed engine {started['policyEngineId']!r}, not the engine it was sent to"
    )
    assert started["status"] in ("GENERATING", "GENERATED"), (
        f"a new generation started in {started['status']!r}"
    )

    final = _poll(
        lambda: control.get_policy_generation(
            policyEngineId=engine_id, policyGenerationId=generation_id
        ),
        lambda g: g["status"] in ("GENERATED", "GENERATE_FAILED"),
        budget_s=_bounded(ctx, _GENERATION_BUDGET_S),
        what="policy generation",
    )
    assert final["status"] == "GENERATED", (
        f"generation ended {final['status']!r}, reasons {final.get('statusReasons')!r}"
    )
    assert final["name"] == gen_name, f"GetPolicyGeneration name {final['name']!r} != {gen_name!r}"
    assert final["resource"] == {"arn": gateway_arn}, (
        f"GetPolicyGeneration resource {final['resource']!r} is not the gateway it was given"
    )
    assert final["policyGenerationArn"] == (
        f"{engine['policyEngineArn']}/policy-generation/{generation_id}"
    ), f"generation ARN {final['policyGenerationArn']!r} does not nest under its engine's ARN"

    listed = _all_generations(control, engine_id)
    listed_ids = [g["policyGenerationId"] for g in listed]
    assert listed_ids == [generation_id], (
        f"ListPolicyGenerations under a fresh engine gave {len(listed_ids)} id(s): {listed_ids!r}"
    )
    assert listed[0]["status"] == "GENERATED" and listed[0]["name"] == gen_name, (
        f"listed generation disagrees with GetPolicyGeneration: {listed[0]!r}"
    )

    assets = _all_assets(control, engine_id, generation_id)
    assert assets, f"a GENERATED request listed no assets: {assets!r}"
    asset = assets[0]
    asset_id = asset["policyGenerationAssetId"]
    assert _ID.match(asset_id), f"policyGenerationAssetId has the wrong shape: {asset_id!r}"
    generated = asset["definition"]
    statement = next(iter(generated.values()))["statement"]
    action = f'AgentCore::Action::"{target_name}___{_TOOL}"'
    assert action in statement, (
        f"the generated statement does not name the gateway's tool {action}: {statement!r}"
    )

    policy = control.create_policy(
        policyEngineId=engine_id,
        name=_ident(ctx, "sim2real_acpg_pol_"),
        definition={
            "policyGeneration": {
                "policyGenerationId": generation_id,
                "policyGenerationAssetId": asset_id,
            }
        },
        validationMode="IGNORE_ALL_FINDINGS",
        clientToken=str(uuid.uuid4()),
    )
    policy_id = policy["policyId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_policy(control, engine_id, policy_id), "ResourceNotFoundException"
        )
    )
    assert _ID.match(policy_id), f"policyId has the wrong shape: {policy_id!r}"
    active = _poll(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
        lambda p: p["status"] in ("ACTIVE", "CREATE_FAILED"),
        budget_s=_bounded(ctx, _READY_BUDGET_S),
        what="policy",
    )
    assert active["status"] == "ACTIVE", (
        f"policy from the generated asset ended {active['status']!r}: "
        f"{active.get('statusReasons')!r}"
    )
    assert active["definition"] == generated, (
        f"the policy stores {active['definition']!r}, not the generated asset {generated!r}"
    )

    _delete_policy(control, engine_id, policy_id)
    _delete_engine(control, engine_id)
    try:
        leftover = control.get_policy_generation(
            policyEngineId=engine_id, policyGenerationId=generation_id
        )
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message") or ""
        assert code == "ResourceNotFoundException", (
            f"reading a generation of a deleted engine gave code {code!r}"
        )
        assert _ENGINE_GONE.fullmatch(message), (
            f"not-found message {message!r} does not follow 'Policy engine with ID <id> not found'"
        )
    else:
        raise AssertionError(f"the generation outlived its deleted engine: {leftover!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
