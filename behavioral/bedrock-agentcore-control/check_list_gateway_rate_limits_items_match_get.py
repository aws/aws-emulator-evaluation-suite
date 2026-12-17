"""list-gateway-rate-limits-items-match-get."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-rate-limits-items-match-get"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_FIELDS = (
    "createdAt", "description", "dimensionKeys", "entries",
    "gatewayIdentifier", "rateLimitId", "status", "updatedAt",
)


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _wait_for(read, done, what, budget_s=180.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _gateway_status(acc, gateway_id):
    try:
        return acc.get_gateway(gatewayIdentifier=gateway_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_gateway(acc, gateway_id):
    """Delete the gateway once it is out of a transitional state and wait until it is gone."""
    _wait_for(lambda: _gateway_status(acc, gateway_id),
              lambda s: s not in ("CREATING", "UPDATING"), "gateway settled", 15.0)
    try:
        acc.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _gateway_status(acc, gateway_id), lambda s: s is None, "gateway deleted", 40.0)


def _listed(acc, gateway_id):
    """Every rate limit ListGatewayRateLimits returns for the gateway, one item per page."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"gatewayIdentifier": gateway_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_gateway_rate_limits(**kwargs)
        for item in page["rateLimits"]:
            found[item["rateLimitId"]] = item
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListGatewayRateLimits kept returning a nextToken after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGatewayRateLimits item, read one per page, carries the same createdAt, description,
    dimension keys, entries, gateway, id, status and updatedAt as GetGatewayRateLimit returns.
    """
    acc = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-rlrel-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    gateway_id = acc.create_gateway(
        name=ctx.unique_name("sim2real-rlrel-gw-"), roleArn=role_arn,
        protocolType="MCP", authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(acc, gateway_id))
    gw = _wait_for(lambda: _gateway_status(acc, gateway_id),
                   lambda s: s not in ("CREATING", None), "gateway ready")
    assert gw == "READY", f"gateway settled in {gw!r}, expected 'READY'"

    named = acc.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id, rateLimitId="per-target-quota",
        description="requests per target per minute",
        dimensionKeys=["targetName", "toolName"],
        entries=[
            {"dimensions": {"targetName": "orders", "toolName": "*"},
             "requests": [{"rate": 240, "period": "minute"}]},
            {"dimensions": {"targetName": "*", "toolName": "*"},
             "requests": [{"rate": 60, "period": "minute"}]},
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_gateway_rate_limit(gatewayIdentifier=gateway_id,
                                              rateLimitId="per-target-quota"),
        "ResourceNotFoundException"))
    assert named["rateLimitId"] == "per-target-quota", (
        f"the chosen rateLimitId came back as {named['rateLimitId']!r}"
    )
    minted = acc.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id,
        dimensionKeys=["$.context.iam.principal"],
        entries=[{"dimensions": {"$.context.iam.principal": "*"},
                  "connections": [{"rate": 5, "period": "second"}]}],
    )
    minted_id = minted["rateLimitId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=minted_id),
        "ResourceNotFoundException"))

    ids = ("per-target-quota", minted_id)
    got = {}
    for rid in ids:
        got[rid] = _wait_for(
            lambda rid=rid: acc.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rid),
            lambda r: r["status"] == "ACTIVE", f"rate limit {rid} ACTIVE")

    listed = _wait_for(lambda: _listed(acc, gateway_id),
                       lambda f: all(f.get(rid, {}).get("status") == "ACTIVE" for rid in ids),
                       "both rate limits listed ACTIVE")
    assert set(listed) == set(ids), (
        f"the gateway lists rate limits {sorted(listed)!r}, expected exactly {sorted(ids)!r}"
    )
    for rid in ids:
        item, full = listed[rid], got[rid]
        for field in ("createdAt", "updatedAt", "gatewayIdentifier"):
            assert full.get(field), f"GetGatewayRateLimit for {rid} carries no {field}"
        assert full["gatewayIdentifier"] == gateway_id, (
            f"rate limit {rid} reports gatewayIdentifier {full['gatewayIdentifier']!r}, "
            "not the gateway it was created on"
        )
        for field in _FIELDS:
            assert item.get(field) == full.get(field), (
                f"rate limit {rid}: list item {field}={item.get(field)!r} "
                f"but GetGatewayRateLimit {field}={full.get(field)!r}"
            )
    assert listed["per-target-quota"]["description"] == "requests per target per minute", (
        f"listed description is {listed['per-target-quota'].get('description')!r}"
    )
    assert [e["requests"][0]["rate"] for e in listed["per-target-quota"]["entries"]] == [240, 60], (
        f"listed entries are {listed['per-target-quota']['entries']!r}, expected rates 240 then 60"
    )
    assert listed[minted_id]["dimensionKeys"] == ["$.context.iam.principal"], (
        f"listed dimension keys are {listed[minted_id]['dimensionKeys']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
