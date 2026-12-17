"""list-gateway-rate-limits-pages-concatenate-to-full-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateway-rate-limits-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_KEYS = ["targetName", "toolName", "qualifiedModelId", "$.context.iam.principal"]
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
    role_name = ctx.unique_name("sim2real-grlpage-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    gw_name = "".join(c for c in ctx.unique_name("sim2real-grlpage-") if c.isalnum() or c == "-")
    gateway_id = control.create_gateway(
        name=gw_name, roleArn=role_arn, authorizerType="AWS_IAM", protocolType="MCP",
        tags={"sim2real": CHECK},
    )["gatewayId"]
    ctx.on_cleanup(_teardown(lambda: _drop_gateway(control, gateway_id, budget_s), "ResourceNotFoundException"))
    _wait_for(lambda: control.get_gateway(gatewayIdentifier=gateway_id),
              lambda g: g["status"] == "READY", "gateway READY", budget_s)
    return gateway_id


def _pages(control, gateway_id: str, size):
    """Every page ListGatewayRateLimits returns, following nextToken to the end."""
    pages, token = [], None
    for _ in range(20):
        args = {"gatewayIdentifier": gateway_id}
        if size is not None:
            args["maxResults"] = size
        if token:
            args["nextToken"] = token
        page = control.list_gateway_rate_limits(**args)
        pages.append([item["rateLimitId"] for item in page["rateLimits"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListGatewayRateLimits still returned a nextToken after 20 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGatewayRateLimits paged one or three at a time yields exactly the gateway's rate limits,
    each once, with no page above its maxResults, the same set the unpaged listing returns.
    """
    control = ctx.client("bedrock-agentcore-control")
    budget_s = max(90.0, min(240.0, ctx.time_left() / 5))
    gateway_id = _gateway(ctx, control, budget_s)

    own = [f"sim2real-page-{n}" for n in range(len(_KEYS))]
    ctx.on_cleanup(_teardown(lambda: _drop_rate_limits(control, gateway_id, own, budget_s),
                             "ResourceNotFoundException"))
    for rid, key in zip(own, _KEYS):
        control.create_gateway_rate_limit(
            gatewayIdentifier=gateway_id, rateLimitId=rid, dimensionKeys=[key],
            entries=[{"dimensions": {key: "*"}, "requests": [{"rate": 120.0, "period": "minute"}]}],
        )
    for rid in own:
        _wait_for(lambda r=rid: control.get_gateway_rate_limit(gatewayIdentifier=gateway_id, rateLimitId=r),
                  lambda got: got["status"] not in _STILL_BUSY, f"rate limit {rid} settled", budget_s)

    unpaged = [rid for page in _pages(control, gateway_id, None) for rid in page]
    assert sorted(unpaged) == sorted(own), f"the unpaged listing holds {sorted(unpaged)!r}, expected {own!r}"

    for size in (1, 3):
        pages = _pages(control, gateway_id, size)
        oversized = [p for p in pages if len(p) > size]
        assert not oversized, f"maxResults={size} returned pages {oversized!r}"
        joined = [rid for page in pages for rid in page]
        assert len(joined) == len(set(joined)), f"maxResults={size} repeated an item: {pages!r}"
        assert sorted(joined) == sorted(unpaged), (
            f"maxResults={size} pages {pages!r} do not concatenate to the unpaged list {sorted(unpaged)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
