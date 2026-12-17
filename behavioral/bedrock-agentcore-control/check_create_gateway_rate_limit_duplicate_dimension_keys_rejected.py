"""create-gateway-rate-limit-duplicate-dimension-keys-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-rate-limit-duplicate-dimension-keys-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_STILL_BUSY = ("CREATING", "UPDATING", "DELETING")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done`` holds for the answer; raise quoting the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _gone(read, what: str, budget_s: float) -> None:
    """Read until the resource answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_gateway(control, gateway_id: str, budget_s: float) -> None:
    """Delete the gateway once it is out of a transitional status, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    attempts = 0
    while True:
        try:
            control.delete_gateway(gatewayIdentifier=gateway_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            attempts += 1
            if code not in ("ConflictException", "ValidationException") or attempts >= 10:
                raise
            if time.monotonic() > deadline:
                raise
            time.sleep(min(2 * attempts, 10))
    _gone(lambda: control.get_gateway(gatewayIdentifier=gateway_id), "gateway", budget_s)


def _drop_rate_limits(control, gateway_id: str, ids: list, budget_s: float) -> None:
    """Delete every rate limit, then wait until each one reads as not found."""
    for rid in ids:
        try:
            control.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    for rid in ids:
        _gone(lambda r=rid: control.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=r),
              f"rate limit {rid}", budget_s)


def _gateway(ctx, control, budget_s: float) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-grldup-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    gw_name = "".join(c for c in ctx.unique_name("sim2real-grldup-") if c.isalnum() or c == "-")
    gateway_id = control.create_gateway(
        name=gw_name, roleArn=role_arn, authorizerType="AWS_IAM", protocolType="MCP",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_gateway(control, gateway_id, budget_s), "ResourceNotFoundException"))
    _wait_for(lambda: control.get_gateway(gatewayIdentifier=gateway_id),
              lambda g: g["status"] == "READY", "gateway READY", budget_s)
    return gateway_id


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(control, gateway_id: str) -> set:
    """Every rate limit id the gateway lists, across all pages."""
    ids, token = set(), None
    for _ in range(20):
        args = {"gatewayIdentifier": gateway_id, **({"nextToken": token} if token else {})}
        page = control.list_gateway_rate_limits(**args)
        ids.update(item["rateLimitId"] for item in page["rateLimits"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListGatewayRateLimits still returned a nextToken after 20 pages")


def _limit(key: str, rate: float) -> dict:
    return {"dimensionKeys": [key],
            "entries": [{"dimensions": {key: "*"}, "requests": [{"rate": rate, "period": "minute"}]}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second rate limit on dimension keys a gateway's rate limit already uses is refused with
    ValidationException and is not stored; other keys are accepted, and the same keys once freed.
    """
    control = ctx.client("bedrock-agentcore-control")
    budget_s = max(90.0, min(240.0, ctx.time_left() / 5))
    gateway_id = _gateway(ctx, control, budget_s)

    held, twin, side = "sim2real-dup-held", "sim2real-dup-twin", "sim2real-dup-side"
    ctx.on_cleanup(_teardown(lambda: _drop_rate_limits(control, gateway_id, [held, twin, side], budget_s),
                             "ResourceNotFoundException"))

    def settled(rid):
        return _wait_for(lambda: control.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=rid),
                         lambda got: got["status"] not in _STILL_BUSY, f"rate limit {rid} settled", budget_s)

    control.create_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=held, **_limit("toolName", 60.0))
    assert settled(held)["status"] == "ACTIVE", "the first rate limit on toolName did not become ACTIVE"

    def duplicate():
        return control.create_gateway_rate_limit(
            gatewayIdentifier=gateway_id, rateLimitId=twin, **_limit("toolName", 30.0))

    refused = _refusal(duplicate)
    assert refused == (
        "ValidationException", "A limit with dimensionKeys [toolName] already exists for this gateway"
    ), (
        f"a second rate limit on toolName was refused with {refused!r}"
    )
    absent = _refusal(lambda: control.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=twin))
    assert absent == ("ResourceNotFoundException", f"Rate limit not found: {twin}"), (
        f"reading the refused rate limit answered {absent!r}"
    )
    assert _listed(control, gateway_id) == {held}, f"after the refusal the gateway lists {_listed(control, gateway_id)!r}"

    control.create_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=side, **_limit("targetName", 60.0))
    assert settled(side)["status"] == "ACTIVE", "a rate limit on targetName did not become ACTIVE"

    control.delete_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=held)
    _gone(lambda: control.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=held),
          f"rate limit {held}", budget_s)
    duplicate()
    restored = settled(twin)
    assert (restored["status"], restored["dimensionKeys"]) == ("ACTIVE", ["toolName"]), (
        f"the same create once toolName was freed read back {restored!r}"
    )
    assert _listed(control, gateway_id) == {side, twin}, f"the gateway finally lists {_listed(control, gateway_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
