"""list-gateways-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-gateways-unissued-next-token-rejected"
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

def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGateways refuses a nextToken it never issued, while the token its own first page
    returned continues the listing.
    """
    bac = ctx.client("bedrock-agentcore-control")
    own = set(_make_gateways(ctx, bac, 2))

    first = bac.list_gateways(maxResults=1)
    issued = first.get("nextToken")
    assert issued, f"a one-item page of at least {len(own)} gateways carried no nextToken"
    second = bac.list_gateways(maxResults=1, nextToken=issued)
    assert len(second["items"]) == 1, f"the issued token's page held {len(second['items'])} items"
    assert second["items"][0]["gatewayId"] != first["items"][0]["gatewayId"], (
        "the issued token repeated the first page's gateway"
    )

    forged = "sim2realneverissued" + ctx.unique_name("t")
    got = _refusal(lambda: bac.list_gateways(maxResults=1, nextToken=forged))
    expected = (
        "ValidationException",
        "The nextToken value that you provided is invalid or has expired. Get a new nextToken "
        "value and retry your request with it.",
    )
    assert got == expected, f"an unissued nextToken was answered {got!r}, expected {expected!r}"

    again = bac.list_gateways(maxResults=1, nextToken=issued)
    assert len(again["items"]) == 1, (
        f"after the refusal the issued token's page held {len(again['items'])} items, expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
