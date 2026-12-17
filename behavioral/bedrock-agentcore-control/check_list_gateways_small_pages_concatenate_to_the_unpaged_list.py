"""list-gateways-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateways-small-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]


def _gone_ok(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _gateway_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-gwpage-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    return arn


def _when_role_usable(fn):
    """Call fn, retrying (at most 8 times, backing off) while the new role is not yet accepted."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            pending = exc.response["Error"]["Code"] in ("ValidationException", "AccessDeniedException")
            if not pending or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _remove_gateway(bac, gateway_id: str, budget_s: float = 300.0) -> None:
    """Delete the gateway and wait until a read no longer finds it, so its role outlives it."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            status = bac.get_gateway(gatewayIdentifier=gateway_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_gateway(gatewayIdentifier=gateway_id)
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code not in ("ConflictException", "ValidationException"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"gateway still present after {budget_s}s (status {status!r})")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _make_gateways(ctx, bac, count: int) -> list:
    role_arn = _gateway_role(ctx)
    ids = []
    for _ in range(count):
        name = "".join(c for c in ctx.unique_name("sim2real-gwpage-") if c.isalnum() or c == "-")
        gw = _when_role_usable(lambda n=name: bac.create_gateway(
            name=n, protocolType="MCP", authorizerType="AWS_IAM", roleArn=role_arn,
            tags={"sim2real": CHECK},
        ))
        ids.append(gw["gatewayId"])
        ctx.on_cleanup(lambda gid=gw["gatewayId"]: _remove_gateway(bac, gid))
    return ids


def _listed_ids(bac, **kwargs) -> list:
    """Every gatewayId ListGateways returns, following nextToken."""
    ids, token = [], None
    while True:
        page = bac.list_gateways(**kwargs, **({"nextToken": token} if token else {}))
        ids.extend(g["gatewayId"] for g in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGateways paged one item at a time yields every gateway the unpaged list holds, each once,
    with no page over its maxResults.
    """
    bac = ctx.client("bedrock-agentcore-control")
    own = set(_make_gateways(ctx, bac, 3))

    deadline = time.monotonic() + 60.0
    while True:
        unpaged = _listed_ids(bac)
        if own <= set(unpaged) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert own <= set(unpaged), f"{len(own - set(unpaged))} created gateway(s) missing from ListGateways"

    paged, token, pages = [], None, 0
    while True:
        page = bac.list_gateways(maxResults=1, **({"nextToken": token} if token else {}))
        pages += 1
        assert len(page["items"]) <= 1, f"a maxResults=1 page held {len(page['items'])} items"
        paged.extend(g["gatewayId"] for g in page["items"])
        token = page.get("nextToken")
        if not token:
            break
    mine_paged = [g for g in paged if g in own]
    mine_unpaged = [g for g in unpaged if g in own]
    assert len(mine_paged) == len(set(mine_paged)), "a created gateway appeared on more than one page"
    assert set(mine_paged) == own, (
        f"paging by one returned {len(set(mine_paged))} of the {len(own)} created gateways"
    )
    assert sorted(mine_paged) == sorted(mine_unpaged), "paged and unpaged listings disagree on the created gateways"
    assert pages >= len(own), f"{len(own)} gateways came back in only {pages} one-item page(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
