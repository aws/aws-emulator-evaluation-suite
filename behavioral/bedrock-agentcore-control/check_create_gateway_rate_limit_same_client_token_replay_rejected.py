"""create-gateway-rate-limit-same-client-token-replay-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rate-limit-same-client-token-replay-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

_ENTRIES = [{"dimensions": {"targetName": "*"}, "requests": [{"rate": 120, "period": "minute"}]}]
_SETTLING = ("CREATING", "UPDATING", "DELETING")


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _wait_for(read, done, what, *, limit_s=300.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when ``limit_s`` runs out."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen in {limit_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read, what, *, limit_s=50.0):
    """Wait until ``read`` raises ResourceNotFoundException; any other error raises."""
    stop = time.monotonic() + limit_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{what} still readable after {limit_s:.0f}s of waiting")
        time.sleep(2)


def _drop_gateway(bac, gateway_id):
    """Delete the gateway once it is out of a settling state and wait until it reads as absent."""
    try:
        _wait_for(lambda: bac.get_gateway(gatewayIdentifier=gateway_id)["status"],
                  lambda s: s not in _SETTLING, "gateway to settle", limit_s=20.0)
        bac.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: bac.get_gateway(gatewayIdentifier=gateway_id), "gateway")


def _drop_rate_limit(bac, gateway_id, rate_limit_id):
    try:
        bac.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rate_limit_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _gateway_role(ctx):
    """A role only the AgentCore service may assume, with no permissions: the gateway has no targets."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rlidem-role-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return arn


def _listed(bac, gateway_id):
    pages = bac.get_paginator("list_gateway_rate_limits").paginate(gatewayIdentifier=gateway_id)
    return [r for page in pages for r in page["rateLimits"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replaying CreateGatewayRateLimit with the same client token and identical parameters is refused
    because the gateway already holds a limit on those dimension keys; the first limit stays the only
    one and unchanged, and the same token with other dimension keys creates a second, distinct limit.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateGatewayRateLimit.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _gateway_role(ctx)

    gateway_id = bac.create_gateway(
        name=ctx.unique_name("sim2real-rlidem-gw-"), roleArn=role_arn,
        authorizerType="AWS_IAM", tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _drop_gateway(bac, gid))
    ready = _wait_for(lambda: bac.get_gateway(gatewayIdentifier=gateway_id)["status"],
                      lambda s: s not in _SETTLING, "gateway to leave CREATING")
    assert ready == "READY", f"the gateway settled at {ready!r}, expected 'READY'"

    token = str(uuid.uuid4())
    request = {
        "gatewayIdentifier": gateway_id, "clientToken": token,
        "dimensionKeys": ["targetName"], "entries": _ENTRIES,
        "description": "per-target request ceiling",
    }
    first = bac.create_gateway_rate_limit(**request)
    rate_limit_id = first["rateLimitId"]
    ctx.on_cleanup(lambda rid=rate_limit_id: _drop_rate_limit(bac, gateway_id, rid))
    assert first["dimensionKeys"] == ["targetName"], f"create echoed {first['dimensionKeys']!r}"

    got = _refusal(lambda: bac.create_gateway_rate_limit(**request))
    expected = ("ValidationException", "A limit with dimensionKeys [targetName] already exists for this gateway")
    assert got == expected, f"the identical replay gave {got!r}, expected {expected!r}"

    active = _wait_for(
        lambda: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rate_limit_id),
        lambda r: r["status"] not in _SETTLING, "rate limit to settle",
    )
    assert active["status"] == "ACTIVE", f"the rate limit settled at {active['status']!r}"
    assert active["entries"] == _ENTRIES, (
        f"the refused replay left entries {active['entries']!r}, expected {_ENTRIES!r}"
    )
    listed = [r["rateLimitId"] for r in _listed(bac, gateway_id)]
    assert listed == [rate_limit_id], (
        f"the gateway lists {len(listed)} rate limits after the refused replay, expected only the first"
    )

    # Legal neighbour: the same token on dimension keys the gateway does not hold yet is accepted.
    tool_entries = [{"dimensions": {"toolName": "*"}, "requests": [{"rate": 60, "period": "minute"}]}]
    second = bac.create_gateway_rate_limit(
        gatewayIdentifier=gateway_id, clientToken=token,
        dimensionKeys=["toolName"], entries=tool_entries,
    )
    second_id = second["rateLimitId"]
    ctx.on_cleanup(lambda rid=second_id: _drop_rate_limit(bac, gateway_id, rid))
    assert second_id != rate_limit_id, "the second create returned the first limit's id"
    assert second["dimensionKeys"] == ["toolName"], f"second create echoed {second['dimensionKeys']!r}"
    both = _wait_for(lambda: sorted(r["rateLimitId"] for r in _listed(bac, gateway_id)),
                     lambda ids: len(ids) == 2, "the second limit to list")
    assert both == sorted([rate_limit_id, second_id]), "the listed rate limits are not the two created"

    for rid in (second_id, rate_limit_id):
        _wait_for(lambda r=rid: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=r),
                  lambda r: r["status"] not in _SETTLING, "rate limit to settle")
        bac.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rid)
        _gone(lambda r=rid: bac.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=r),
              "deleted rate limit", limit_s=120.0)
    _drop_gateway(bac, gateway_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
