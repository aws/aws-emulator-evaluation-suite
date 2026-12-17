"""gateway-rule-ids-listed-by-list-gateway-rules."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gateway-rule-ids-listed-by-list-gateway-rules"
GROUP = "state"
SERVICES = ["bedrock-agentcore-control"]

_BUSY = ("CREATING", "UPDATING", "DELETING", "SYNCHRONIZING")


def _gone_ok(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _settle(read, *, budget_s, what):
    """Read a status until it leaves a busy state; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value["status"] not in _BUSY:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {value['status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_when_idle(read_status, delete, *, budget_s=420):
    """Send one delete once the resource is idle, then wait until it reads not-found."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            status = read_status()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in _BUSY:
            delete()
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still present ({status}) after teardown budget")
        time.sleep(2)


def _gateway_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gwr-role-")[:64]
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
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_gateway(ac, name, role_arn):
    """CreateGateway, retried while a just-created role is not yet usable (bounded)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ac.create_gateway(
                name=name, roleArn=role_arn, authorizerType="AWS_IAM", tags={"sim2real": CHECK}
            )["gatewayId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _listed_rules(ac, gateway_id):
    """Every rule ListGatewayRules returns, one per page, by rule id."""
    found = {}
    token = None
    for _ in range(50):
        kwargs = {"gatewayIdentifier": gateway_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = ac.list_gateway_rules(**kwargs)
        for rule in page["gatewayRules"]:
            assert rule["ruleId"] not in found, "a rule id appeared on two pages of one listing"
            found[rule["ruleId"]] = rule
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListGatewayRules kept returning nextToken for 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ruleId CreateGatewayRule returns is the id ListGatewayRules lists for that gateway,
    with the rule's priority and description; a deleted rule leaves the listing, its sibling stays.
    """
    ac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)
    gw_name = ctx.unique_name("sim2real-gwr-").lower().replace("_", "-")[:48].rstrip("-")
    gateway_id = _create_gateway(ac, gw_name, role_arn)
    ctx.on_cleanup(lambda gid=gateway_id: _delete_when_idle(
        lambda: ac.get_gateway(gatewayIdentifier=gid)["status"],
        lambda: ac.delete_gateway(gatewayIdentifier=gid),
    ))
    gateway = _settle(lambda: ac.get_gateway(gatewayIdentifier=gateway_id), budget_s=300, what="gateway")
    assert gateway["status"] == "READY", f"gateway settled in {gateway['status']!r}"

    target_name = ctx.unique_name("sim2real-gwr-tgt-").lower().replace("_", "-")[:100]
    target_id = ac.create_gateway_target(
        gatewayIdentifier=gateway_id,
        name=target_name,
        targetConfiguration={
            "http": {"passthrough": {"endpoint": "https://example.com", "protocolType": "CUSTOM"}}
        },
        credentialProviderConfigurations=[{
            "credentialProviderType": "GATEWAY_IAM_ROLE",
            "credentialProvider": {"iamCredentialProvider": {"service": "execute-api"}},
        }],
    )["targetId"]
    ctx.on_cleanup(lambda tid=target_id: _delete_when_idle(
        lambda: ac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=tid)["status"],
        lambda: ac.delete_gateway_target(gatewayIdentifier=gateway_id, targetId=tid),
    ))
    target = _settle(
        lambda: ac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id),
        budget_s=240, what="gateway target",
    )
    assert target["status"] == "READY", f"gateway target settled in {target['status']!r}"

    route = [{"routeToTarget": {"staticRoute": {"targetName": target_name}}}]
    made = {}
    for priority, text in ((40, "route the lower tier"), (70, "route the upper tier")):
        rule_id = ac.create_gateway_rule(
            gatewayIdentifier=gateway_id, priority=priority, actions=route, description=text
        )["ruleId"]
        ctx.on_cleanup(lambda rid=rule_id: _delete_when_idle(
            lambda: ac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rid)["status"],
            lambda: ac.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rid),
        ))
        made[rule_id] = (priority, text)
    assert len(made) == 2, "two CreateGatewayRule calls returned the same ruleId"

    for rule_id in made:
        _settle(
            lambda rid=rule_id: ac.get_gateway_rule(gatewayIdentifier=gateway_id, ruleId=rid),
            budget_s=120, what="gateway rule",
        )

    deadline = time.monotonic() + 120
    while True:
        listed = _listed_rules(ac, gateway_id)
        if all(r in listed for r in made) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for rule_id, (priority, text) in made.items():
        assert rule_id in listed, f"a created rule id is missing from ListGatewayRules ({len(listed)} listed)"
        got = listed[rule_id]
        assert (got["priority"], got.get("description")) == (priority, text), (
            f"listed rule has priority/description {(got['priority'], got.get('description'))!r}, "
            f"expected {(priority, text)!r}"
        )
        assert got["status"] == "ACTIVE", f"listed rule status was {got['status']!r}"
        assert got["gatewayArn"] == gateway["gatewayArn"], "listed rule names another gateway"

    dropped, kept = list(made)
    ac.delete_gateway_rule(gatewayIdentifier=gateway_id, ruleId=dropped)
    deadline = time.monotonic() + 120
    while True:
        listed = _listed_rules(ac, gateway_id)
        if dropped not in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert dropped not in listed, "the deleted rule is still listed after 120s"
    assert kept in listed, "deleting one rule removed its sibling from the listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
