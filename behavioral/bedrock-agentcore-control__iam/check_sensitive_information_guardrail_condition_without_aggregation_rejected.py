"""sensitive-information-guardrail-condition-without-aggregation-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sensitive-information-guardrail-condition-without-aggregation-rejected"
GROUP = "policy-validation"
SERVICES = ["bedrock-agentcore-control", "iam"]

_FIELD = "memo"
_TOOL_OP = "postMemo"
_SETTLING = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")
_NO_AGGREGATION = (
    "SensitiveInformation guardrail requires an aggregation method call (e.g. count(), "
    "categories(), maxConfidenceScore(), minConfidenceScore()). Per-category indexing is not "
    "supported for SensitiveInformation."
)


def _swallow_missing(undo, *codes: str):
    """Run ``undo`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _poll(read, finished, *, budget_s: float, label: str):
    """Read until ``finished(value)``; raise with the last value once ``budget_s`` elapses."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} never settled in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_and_confirm(read, delete, *, budget_s: float, label: str) -> None:
    """Wait out a settling status, delete once, then read until ResourceNotFoundException."""
    try:
        _poll(lambda: read()["status"], lambda s: s not in _SETTLING,
              budget_s=budget_s, label=label)
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + budget_s
    while True:
        try:
            state = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still reads {state!r} after its delete")
        time.sleep(2)


def _refusal(call):
    """The (code, message) a refused ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _memo_api() -> str:
    """An OpenAPI document with one POST operation whose JSON body carries a string ``memo``."""
    return json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "memo-desk", "version": "1.0.0"},
        "servers": [{"url": "https://example.com"}],
        "paths": {"/memos": {"post": {
            "operationId": _TOOL_OP,
            "description": "Files a memo.",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object",
                "properties": {_FIELD: {"type": "string", "description": "Memo text."}},
                "required": [_FIELD],
            }}}},
            "responses": {"200": {"description": "Filed."}},
        }}},
    })


def _compact(prefix: str, ctx) -> str:
    """A unique name of letters, digits and underscores that fits a 48-character limit."""
    return (prefix + ctx.unique_name("").replace("-", "_"))[:48]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicy refuses a SensitiveInformation guardrail indexed per category, which only
    aggregations such as count() may read, while the same condition with count() and a
    ContentFilter indexed per category on that field are both accepted and become ACTIVE.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-sigr-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    gateway = None
    for attempt in range(6):
        try:
            gateway = control.create_gateway(
                name=_compact("sim2realsigr", ctx).replace("_", ""), roleArn=role_arn,
                authorizerType="AWS_IAM", protocolType="MCP", tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it; nothing exposes when.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    gateway_id, gateway_arn = gateway["gatewayId"], gateway["gatewayArn"]
    ctx.on_cleanup(lambda: _delete_and_confirm(
        lambda: control.get_gateway(gatewayIdentifier=gateway_id),
        lambda: control.delete_gateway(gatewayIdentifier=gateway_id),
        budget_s=240, label="gateway"))
    status = _poll(lambda: control.get_gateway(gatewayIdentifier=gateway_id)["status"],
                   lambda s: s not in _SETTLING, budget_s=240, label="gateway")
    assert status == "READY", f"gateway settled at {status!r}, expected 'READY'"

    target_name = "memodesk"
    target_id = control.create_gateway_target(
        gatewayIdentifier=gateway_id, name=target_name,
        targetConfiguration={"mcp": {"openApiSchema": {"inlinePayload": _memo_api()}}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {"service": "execute-api"}},
        }],
    )["targetId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: control.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        budget_s=240, label="gateway target"))
    target = _poll(
        lambda: control.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in _SETTLING, budget_s=240, label="gateway target")
    assert target["status"] == "READY", (
        f"target settled at {target['status']!r}, expected 'READY': {target.get('statusReasons')!r}"
    )

    engine_id = control.create_policy_engine(
        name=_compact("sim2realsigr", ctx), tags={"sim2real": CHECK})["policyEngineId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(
        lambda: control.get_policy_engine(policyEngineId=engine_id),
        lambda: control.delete_policy_engine(policyEngineId=engine_id),
        budget_s=180, label="policy engine"))
    engine = _poll(lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
                   lambda s: s not in _SETTLING, budget_s=180, label="policy engine")
    assert engine == "ACTIVE", f"policy engine settled at {engine!r}, expected 'ACTIVE'"

    scope = (f'forbid (principal, action == AgentCore::Action::"{target_name}___{_TOOL_OP}", '
             f'resource == AgentCore::Gateway::"{gateway_arn}") when guardrails {{ ')
    field = f"[context.input.{_FIELD}]"
    statements = {
        "counted": scope + f'BedrockGuardrails::SensitiveInformation(["EMAIL"], {field})'
                           ".count() > 0 };",
        "indexed": scope + f'BedrockGuardrails::SensitiveInformation(["EMAIL"], {field})'
                           '["EMAIL"].confidenceScore.greaterThan(decimal("0.4")) };',
        "filtered": scope + f'BedrockGuardrails::ContentFilter(["HATE"], {field})'
                            '["HATE"].confidenceScore.greaterThan(decimal("0.4")) };',
    }
    names = {key: _compact(f"sim2real{key}", ctx) for key in statements}

    def create(key: str) -> dict:
        return control.create_policy(
            policyEngineId=engine_id, name=names[key],
            definition={"policy": {"statement": statements[key]}},
            validationMode="IGNORE_ALL_FINDINGS",
        )

    accepted = {}
    for key in ("counted", "filtered"):
        policy_id = create(key)["policyId"]
        ctx.on_cleanup(lambda pid=policy_id: _delete_and_confirm(
            lambda: control.get_policy(policyEngineId=engine_id, policyId=pid),
            lambda: control.delete_policy(policyEngineId=engine_id, policyId=pid),
            budget_s=120, label="policy"))
        settled = _poll(lambda pid=policy_id: control.get_policy(
            policyEngineId=engine_id, policyId=pid),
            lambda p: p["status"] not in _SETTLING, budget_s=120, label=f"{key} policy")
        assert settled["status"] == "ACTIVE", (
            f"the {key} guardrail policy settled at {settled['status']!r}, expected 'ACTIVE': "
            f"{settled.get('statusReasons')!r}"
        )
        accepted[policy_id] = names[key]

    got = _refusal(lambda: create("indexed"))
    assert got == ("ValidationException", _NO_AGGREGATION), (
        f"a SensitiveInformation condition indexed per category answered {got!r}, expected "
        f"ValidationException with {_NO_AGGREGATION!r}"
    )

    listed = {p["policyId"]: p["name"]
              for page in control.get_paginator("list_policies").paginate(
                  policyEngineId=engine_id)
              for p in page["policies"]}
    assert listed == accepted, (
        f"the engine lists {sorted(listed.values())!r}; expected only the two accepted policies "
        f"{sorted(accepted.values())!r} and not {names['indexed']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
