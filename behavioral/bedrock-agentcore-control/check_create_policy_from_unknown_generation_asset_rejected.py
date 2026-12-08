"""create-policy-from-unknown-generation-asset-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-from-unknown-generation-asset-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_WAIT_BUDGET_S = 600
_TOOL_NAME = "list_berths"
_RESOURCE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-[a-z0-9_]{10}$")


class _Waiter:
    """Bounded reads under the check's remaining time, backing off from 2 s."""

    def __init__(self, ctx, cap_s):
        left = ctx.time_left()
        self.cap_s = cap_s if left is None else max(30.0, min(cap_s, left - 90.0))

    def until(self, read, ok, label):
        stop, pause, seen = time.monotonic() + self.cap_s, 2.0, None
        while True:
            seen = read()
            if ok(seen):
                return seen
            if time.monotonic() + pause > stop:
                raise AssertionError(
                    f"{label}: no terminal answer in {self.cap_s:.0f}s, saw {seen!r}"
                )
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)

    def absent(self, read, label):
        stop, pause = time.monotonic() + self.cap_s, 2.0
        while True:
            try:
                seen = read()
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() + pause > stop:
                raise AssertionError(f"{label} still present after {self.cap_s:.0f}s: {seen!r}")
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)


def _swallow_missing(fn, *codes):
    def go():
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return go


def _refusal(call):
    """``(code, message)`` of the refused call; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


def _underscored(ctx, stem):
    return ctx.unique_name(stem).replace("-", "_")[:40]


def _policy_names(control, engine_id):
    names, token = set(), None
    while True:
        args = {"policyEngineId": engine_id, **({"nextToken": token} if token else {})}
        page = control.list_policies(**args)
        names |= {p["name"] for p in page.get("policies", [])}
        token = page.get("nextToken")
        if not token:
            return names


def _first_asset(control, engine_id, generation_id):
    page = control.list_policy_generation_assets(
        policyEngineId=engine_id, policyGenerationId=generation_id
    )
    assets = page.get("policyGenerationAssets") or []
    assert assets, f"the GENERATED request returned no assets: {page!r}"
    return assets[0]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicy naming an asset id its generation never produced is refused and stores no
    policy, while the same request naming the generation's real asset creates an ACTIVE policy.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    waiter = _Waiter(ctx, _WAIT_BUDGET_S)

    def assume(principal):
        return json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": principal},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        )

    exec_role = ctx.unique_name("sim2real-acpr-exec-")
    exec_arn = iam.create_role(
        RoleName=exec_role,
        AssumeRolePolicyDocument=assume("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))

    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as archive:
        archive.writestr("app.py", "def main(event, context):\n    return {'berths': []}\n")
    fn_name = ctx.unique_name("sim2real-acpr-fn-")
    fn_arn = None
    for attempt in range(1, 9):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Role=exec_arn,
                Handler="app.main",
                Code={"ZipFile": blob.getvalue()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as err:
            # The execution role is seconds old and may not be assumable by Lambda yet.
            if err.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 8:
                raise
            time.sleep(min(2**attempt, 10))
    ctx.on_cleanup(
        _swallow_missing(
            lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException"
        )
    )

    gw_role = ctx.unique_name("sim2real-acpr-gwr-")
    gw_role_arn = iam.create_role(
        RoleName=gw_role,
        AssumeRolePolicyDocument=assume("bedrock-agentcore.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=gw_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="call-tool",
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
        _swallow_missing(
            lambda: iam.delete_role_policy(RoleName=gw_role, PolicyName="call-tool"),
            "NoSuchEntity",
        )
    )

    def propagated(call):
        for attempt in range(1, 9):
            try:
                return call()
            except ClientError as err:
                # AgentCore checks that it can assume the gateway role; a new role needs a moment.
                code = err.response["Error"]["Code"]
                text = err.response["Error"].get("Message", "")
                if code != "ValidationException" or "AssumeRole" not in text:
                    raise
                if attempt == 8:
                    raise
                time.sleep(min(2**attempt, 10))

    gw_args = {
        "name": ctx.unique_name("sim2real-acpr-gw-"),
        "roleArn": gw_role_arn,
        "protocolType": "MCP",
        "authorizerType": "AWS_IAM",
        "clientToken": uuid.uuid4().hex + "a",
        "tags": {"sim2real": CHECK},
    }
    gateway = propagated(lambda: control.create_gateway(**gw_args))
    gateway_id = gateway["gatewayId"]

    def drop_gateway():
        for item in control.list_gateway_targets(gatewayIdentifier=gateway_id).get("items", []):
            tid = item["targetId"]
            control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)
            waiter.absent(
                lambda tid=tid: control.get_gateway_target(
                    gatewayIdentifier=gateway_id, targetId=tid
                ),
                "gateway target",
            )
        control.delete_gateway(gatewayIdentifier=gateway_id)
        waiter.absent(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "gateway")

    ctx.on_cleanup(_swallow_missing(drop_gateway, "ResourceNotFoundException"))
    gw_state = waiter.until(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
        lambda st: st in ("READY", "FAILED"),
        "gateway",
    )
    assert gw_state == "READY", f"gateway reached {gw_state!r} instead of READY"

    tgt_args = {
        "gatewayIdentifier": gateway_id,
        "name": ctx.unique_name("sim2real-acpr-tg-"),
        "clientToken": uuid.uuid4().hex + "b",
        "targetConfiguration": {
            "mcp": {
                "lambda": {
                    "lambdaArn": fn_arn,
                    "toolSchema": {
                        "inlinePayload": [
                            {
                                "name": _TOOL_NAME,
                                "description": "Lists free berths in a marina.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {"marina": {"type": "string"}},
                                    "required": ["marina"],
                                },
                            }
                        ]
                    },
                }
            }
        },
        "credentialProviderConfigurations": [{"credentialProviderType": "GATEWAY_IAM_ROLE"}],
    }
    target_id = propagated(lambda: control.create_gateway_target(**tgt_args))["targetId"]
    tgt_state = waiter.until(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)[
            "status"
        ],
        lambda st: st in ("READY", "FAILED"),
        "gateway target",
    )
    assert tgt_state == "READY", f"gateway target reached {tgt_state!r} instead of READY"

    engine_id = control.create_policy_engine(
        name=_underscored(ctx, "sim2real_acpr_pe_"), clientToken=uuid.uuid4().hex + "c"
    )["policyEngineId"]

    def drop_engine():
        control.delete_policy_engine(policyEngineId=engine_id)
        waiter.absent(lambda: control.get_policy_engine(policyEngineId=engine_id), "policy engine")

    ctx.on_cleanup(_swallow_missing(drop_engine, "ResourceNotFoundException"))
    pe_state = waiter.until(
        lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
        lambda st: st in ("ACTIVE", "CREATE_FAILED"),
        "policy engine",
    )
    assert pe_state == "ACTIVE", f"policy engine reached {pe_state!r} instead of ACTIVE"

    generation_name = _underscored(ctx, "sim2real_acpr_pg_")
    generation_id = control.start_policy_generation(
        policyEngineId=engine_id,
        name=generation_name,
        resource={"arn": gateway["gatewayArn"]},
        content={"rawText": f"Let any caller run the {_TOOL_NAME} tool."},
        clientToken=uuid.uuid4().hex + "d",
    )["policyGenerationId"]
    assert _RESOURCE_ID.match(generation_id), (
        f"policyGenerationId has the wrong shape: {generation_id!r}"
    )
    done = waiter.until(
        lambda: control.get_policy_generation(
            policyEngineId=engine_id, policyGenerationId=generation_id
        ),
        lambda g: g["status"] in ("GENERATED", "GENERATE_FAILED"),
        "policy generation",
    )
    assert done["status"] == "GENERATED", (
        f"generation reached {done['status']!r}: {done.get('statusReasons')!r}"
    )
    real_asset = _first_asset(control, engine_id, generation_id)["policyGenerationAssetId"]
    assert _RESOURCE_ID.match(real_asset), (
        f"policyGenerationAssetId has the wrong shape: {real_asset!r}"
    )
    unknown_asset = f"{generation_name}-zzzzzzzzzz"
    assert _RESOURCE_ID.match(unknown_asset), "the made-up asset id lacks the legal id shape"
    assert unknown_asset != real_asset, "the made-up asset id collided with the real one"

    refused_name = _underscored(ctx, "sim2real_acpr_bad_")
    got = _refusal(
        lambda: control.create_policy(
            policyEngineId=engine_id,
            name=refused_name,
            definition={
                "policyGeneration": {
                    "policyGenerationId": generation_id,
                    "policyGenerationAssetId": unknown_asset,
                }
            },
            validationMode="IGNORE_ALL_FINDINGS",
            clientToken=uuid.uuid4().hex + "e",
        )
    )
    want = ("ResourceNotFoundException", "Policy Generation Asset Not found")
    assert got == want, f"CreatePolicy from an unknown asset answered {got!r}, expected {want!r}"
    assert refused_name not in _policy_names(control, engine_id), (
        "the refused CreatePolicy still stored a policy under its name"
    )

    kept_name = _underscored(ctx, "sim2real_acpr_ok_")
    policy_id = control.create_policy(
        policyEngineId=engine_id,
        name=kept_name,
        definition={
            "policyGeneration": {
                "policyGenerationId": generation_id,
                "policyGenerationAssetId": real_asset,
            }
        },
        validationMode="IGNORE_ALL_FINDINGS",
        clientToken=uuid.uuid4().hex + "f",
    )["policyId"]

    def drop_policy():
        control.delete_policy(policyEngineId=engine_id, policyId=policy_id)
        waiter.absent(
            lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id), "policy"
        )

    ctx.on_cleanup(_swallow_missing(drop_policy, "ResourceNotFoundException"))
    assert _RESOURCE_ID.match(policy_id), f"policyId has the wrong shape: {policy_id!r}"
    created = waiter.until(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
        lambda p: p["status"] in ("ACTIVE", "CREATE_FAILED"),
        "policy",
    )
    assert created["status"] == "ACTIVE", (
        f"the policy from the real asset reached {created['status']!r}: "
        f"{created.get('statusReasons')!r}"
    )
    names = _policy_names(control, engine_id)
    assert kept_name in names and refused_name not in names, (
        f"ListPolicies should hold the accepted policy and not the refused one: {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
