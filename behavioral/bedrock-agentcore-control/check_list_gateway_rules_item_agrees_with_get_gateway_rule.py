"""list-gateway-rules-item-agrees-with-get-gateway-rule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-rules-item-agrees-with-get-gateway-rule"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

# The members a ListGatewayRules item shares with GetGatewayRule's output.
_SHARED = (
    "actions", "conditions", "createdAt", "description", "gatewayArn", "priority", "ruleId",
    "status", "system", "updatedAt",
)
# The members every ListGatewayRules item carries, whatever the rule's settings.
_REQUIRED = ("actions", "createdAt", "gatewayArn", "priority", "ruleId", "status", "updatedAt")
_GATEWAY_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_TARGET_ID = re.compile(r"[0-9a-zA-Z]{10}")
_RULE_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done`` holds, backing off from 2 s; raise naming the last read on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _gone(read, *, budget_s: float = 240.0) -> tuple:
    """(code, message) once ``read`` is refused; raises while it keeps succeeding past the budget."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_then_wait(delete, read, *, budget_s: float = 300.0):
    """Issue ``delete`` and poll ``read`` until it reports the resource not found."""
    delete()
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gateway_role(ctx) -> str:
    """A role the gateway assumes, allowed only to invoke this account's API Gateway stages."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-gwrule-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:*/*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="invoke-own-apis", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="invoke-own-apis"), "NoSuchEntity")
    )
    return arn


def _create_gateway(bac, name, role_arn):
    """CreateGateway, retried while a just-created role is not yet assumable."""
    for attempt in range(8):
        try:
            return bac.create_gateway(
                name=name, roleArn=role_arn, authorizerType="AWS_IAM",
                description="sim2real gateway for rule reads", tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _listed(bac, gateway_id) -> dict:
    """Every ListGatewayRules item of the gateway by ruleId, read one item per page."""
    items, token = {}, None
    for _ in range(20):
        kwargs = {"gatewayIdentifier": gateway_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = bac.list_gateway_rules(**kwargs)
        for rule in page["gatewayRules"]:
            assert rule["ruleId"] not in items, "a gateway rule appeared on two pages"
            items[rule["ruleId"]] = rule
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError("ListGatewayRules did not end after 20 pages")


def _disagree(item: dict, got: dict) -> dict:
    """Shared members whose list and get values differ, as (list, get) pairs."""
    return {k: (item.get(k), got.get(k)) for k in _SHARED if item.get(k) != got.get(k)}


def _absent(item: dict) -> list:
    """Required members a ListGatewayRules item leaves out or returns as null."""
    return [k for k in _REQUIRED if item.get(k) is None]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGatewayRules item matches GetGatewayRule for the same rule on every shared member,
    for two rules of one gateway and again after UpdateGatewayRule changes one of them.
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)

    made = _create_gateway(bac, ctx.unique_name("sim2real-gwr-"), role_arn)
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_then_wait(
            lambda: bac.delete_gateway(gatewayIdentifier=gateway_id),
            lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
        ),
        "ResourceNotFoundException",
    ))
    assert _GATEWAY_ID.fullmatch(gateway_id), f"gatewayId of {len(gateway_id)} chars is not a gateway id"
    gateway_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:gateway/{gateway_id}"
    assert made["gatewayArn"] == gateway_arn, "gatewayArn is not this account's gateway ARN ending in the id"
    gw = _until(
        lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
        lambda g: g["status"] not in ("CREATING",), budget_s=240, what="gateway leaving CREATING",
    )
    assert gw["status"] == "READY", f"gateway settled in {gw['status']!r}, not READY"

    target_name = ctx.unique_name("sim2real-rt-")[:100]
    # A passthrough target at a documentation host; no request is ever routed through it.
    target_id = bac.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={"http": {"passthrough": {
            "endpoint": "https://example.com", "protocolType": "CUSTOM"}}},
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {"service": "execute-api"}},
        }],
    )["targetId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_then_wait(
            lambda: bac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
            lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        ),
        "ResourceNotFoundException",
    ))
    assert _TARGET_ID.fullmatch(target_id), f"targetId of {len(target_id)} chars is not a target id"
    tgt = _until(
        lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda t: t["status"] not in ("CREATING",), budget_s=180, what="target leaving CREATING",
    )
    assert tgt["status"] == "READY", f"gateway target settled in {tgt['status']!r}, not READY"

    route = [{"routeToTarget": {"staticRoute": {"targetName": target_name}}}]
    specs = {
        "plain": {"priority": 40, "actions": route, "description": "sim2real catch-all route"},
        "scoped": {"priority": 20, "actions": route, "description": "sim2real path-scoped route",
                   "conditions": [{"matchPaths": {"anyOf": [f"/{target_name}/*"]}}]},
    }
    rule_ids = {}
    for label, spec in specs.items():
        rid = bac.create_gateway_rule(gatewayIdentifier=gateway_id, **spec)["ruleId"]
        ctx.on_cleanup(_teardown(
            lambda r=rid: _delete_then_wait(
                lambda: bac.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=r),
                lambda: bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=r),
            ),
            "ResourceNotFoundException",
        ))
        assert _RULE_ID.fullmatch(rid), f"ruleId of the {label} rule is not a lowercase UUID"
        rule_ids[label] = rid
    for label, rid in rule_ids.items():
        rule = _until(
            lambda r=rid: bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=r),
            lambda g: g["status"] == "ACTIVE", budget_s=180, what=f"{label} rule reaching ACTIVE",
        )
        sent = specs[label]
        echoed = {k: rule.get(k) for k in sent}
        assert echoed == sent, f"GetGatewayRule of the {label} rule returned {echoed!r}, sent {sent!r}"

    listed = _listed(bac, gateway_id)
    assert set(rule_ids.values()) <= set(listed), (
        f"ListGatewayRules held {len(set(rule_ids.values()) & set(listed))} of the 2 created rules"
    )
    for label, rid in rule_ids.items():
        assert not _absent(listed[rid]), f"{label} rule: list item lacks {_absent(listed[rid])!r}"
        assert listed[rid]["gatewayArn"] == gateway_arn, f"{label} rule: listed gatewayArn is not the gateway's"
        got = bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rid)
        assert not _disagree(listed[rid], got), (
            f"{label} rule: list and get disagree on {_disagree(listed[rid], got)!r}"
        )

    scoped = rule_ids["scoped"]
    bac.update_gateway_rule(
        gatewayIdentifier=gateway_id, ruleId=scoped, priority=60,
        description="sim2real path-scoped route, demoted",
    )
    got = _until(
        lambda: bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=scoped),
        lambda g: g["status"] == "ACTIVE" and g["priority"] == 60,
        budget_s=180, what="updated rule reaching ACTIVE at priority 60",
    )
    after = _listed(bac, gateway_id)[scoped]
    assert not _absent(after), f"after update, list item lacks {_absent(after)!r}"
    assert not _disagree(after, got), f"after update, list and get disagree on {_disagree(after, got)!r}"
    assert (after["priority"], after.get("description"), after.get("conditions")) == (
        60, "sim2real path-scoped route, demoted", specs["scoped"]["conditions"]
    ), f"listed rule after update is {(after['priority'], after.get('description'), after.get('conditions'))!r}"

    bac.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=scoped)
    code, message = _gone(lambda: bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=scoped))
    assert code == "ResourceNotFoundException", f"a deleted rule read back as {code!r}"
    assert message.replace(scoped, "<id>") == "GatewayRule <id> not found", (
        f"the not-found message for the deleted rule, its id elided, is {message.replace(scoped, '<id>')!r}"
    )
    remaining = _listed(bac, gateway_id)
    assert scoped not in remaining and rule_ids["plain"] in remaining, (
        "after deleting one rule the listing should drop it and keep the other"
    )

    # Tear down in the body, child first, so the role outlives everything that uses it.
    _delete_then_wait(
        lambda: bac.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_ids["plain"]),
        lambda: bac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rule_ids["plain"]),
    )
    _delete_then_wait(
        lambda: bac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        lambda: bac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
    )
    _delete_then_wait(
        lambda: bac.delete_gateway(gatewayIdentifier=gateway_id),
        lambda: bac.get_gateway(gatewayIdentifier=gateway_id),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
