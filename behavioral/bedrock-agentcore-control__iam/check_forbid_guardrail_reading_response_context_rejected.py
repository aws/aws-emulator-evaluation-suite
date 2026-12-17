"""forbid-guardrail-reading-response-context-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "forbid-guardrail-reading-response-context-rejected"
GROUP = "policy-validation"
SERVICES = ["bedrock-agentcore-control", "iam"]

_FIELD = "memo"
_TOOL_OP = "postMemo"
_SETTLING = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")
_OUTPUT_IN_FORBID = (
    "Guardrail 'BedrockGuardrails::ContentFilter' references 'context.output' but a forbid "
    "policy is evaluated on the request. Use 'context.input.*' data paths for this effect."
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
    """CreatePolicy refuses a forbid policy whose guardrail reads context.output, since forbid
    is decided on the request, while the same forbid reading the request's context.input field
    is accepted and becomes ACTIVE.
    """
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-gout-")[:64]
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
                name=_compact("sim2realgout", ctx).replace("_", ""), roleArn=role_arn,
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
        name=_compact("sim2realgout", ctx), tags={"sim2real": CHECK})["policyEngineId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(
        lambda: control.get_policy_engine(policyEngineId=engine_id),
        lambda: control.delete_policy_engine(policyEngineId=engine_id),
        budget_s=180, label="policy engine"))
    engine = _poll(lambda: control.get_policy_engine(policyEngineId=engine_id)["status"],
                   lambda s: s not in _SETTLING, budget_s=180, label="policy engine")
    assert engine == "ACTIVE", f"policy engine settled at {engine!r}, expected 'ACTIVE'"

    scope = (f'forbid (principal, action == AgentCore::Action::"{target_name}___{_TOOL_OP}", '
             f'resource == AgentCore::Gateway::"{gateway_arn}") when guardrails {{ ')
    def guarded(side: str) -> str:
        return (scope + f'BedrockGuardrails::ContentFilter(["HATE"], [context.{side}.{_FIELD}])'
                '["HATE"].confidenceScore.greaterThan(decimal("0.4")) };')

    def create(side: str) -> dict:
        return control.create_policy(
            policyEngineId=engine_id, name=_compact(f"sim2real{side}", ctx),
            definition={"policy": {"statement": guarded(side)}},
            validationMode="IGNORE_ALL_FINDINGS",
        )

    made = create("input")
    policy_id = made["policyId"]
    ctx.on_cleanup(lambda: _delete_and_confirm(
        lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
        lambda: control.delete_policy(policyEngineId=engine_id, policyId=policy_id),
        budget_s=120, label="policy"))
    settled = _poll(lambda: control.get_policy(policyEngineId=engine_id, policyId=policy_id),
                    lambda p: p["status"] not in _SETTLING, budget_s=120, label="input policy")
    assert settled["status"] == "ACTIVE", (
        f"the forbid policy reading context.input settled at {settled['status']!r}, expected "
        f"'ACTIVE': {settled.get('statusReasons')!r}"
    )

    got = _refusal(lambda: create("output"))
    assert got == ("ValidationException", _OUTPUT_IN_FORBID), (
        f"a forbid guardrail reading context.output answered {got!r}, expected "
        f"ValidationException with {_OUTPUT_IN_FORBID!r}"
    )

    listed = [p["policyId"]
              for page in control.get_paginator("list_policies").paginate(
                  policyEngineId=engine_id)
              for p in page["policies"]]
    assert listed == [policy_id], (
        f"the engine lists {len(listed)} policies; expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
