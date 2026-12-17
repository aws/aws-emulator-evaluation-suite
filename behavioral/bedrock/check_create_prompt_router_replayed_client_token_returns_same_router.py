"""create-prompt-router-replayed-client-token-returns-same-router."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-prompt-router-replayed-client-token-returns-same-router"
GROUP = "idempotency"
SERVICES = ["bedrock"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


def _delete_router(bedrock, arn: str) -> None:
    try:
        bedrock.delete_prompt_router(promptRouterArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _custom_routers_named(bedrock, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"type": "custom", "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_prompt_routers(**kwargs)
        found += [r for r in page["promptRouterSummaries"] if r["promptRouterName"] == name]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreatePromptRouter with its client token and identical input returns the same
    router ARN and leaves one router, while the same input under a new token is a name conflict.
    """
    bedrock = ctx.client("bedrock")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    name = ctx.unique_name("sim2real-idemrouter-")
    token = ctx.unique_name("sim2real-token-")
    request = {
        "promptRouterName": name,
        "models": [{"modelArn": lite}, {"modelArn": pro}],
        "routingCriteria": {"responseQualityDifference": 25.0},
        "fallbackModel": {"modelArn": lite},
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    first_arn = bedrock.create_prompt_router(clientRequestToken=token, **request)["promptRouterArn"]
    ctx.on_cleanup(lambda arn=first_arn: _delete_router(bedrock, arn))

    replay_arn = bedrock.create_prompt_router(clientRequestToken=token, **request)["promptRouterArn"]
    if replay_arn != first_arn:
        ctx.on_cleanup(lambda arn=replay_arn: _delete_router(bedrock, arn))
    assert replay_arn == first_arn, (
        f"the replayed token returned a different router ARN ({replay_arn!r} vs {first_arn!r})"
    )

    router_id = first_arn.rsplit("/", 1)[-1]
    fresh_token = ctx.unique_name("sim2real-token-")
    got = _refusal(lambda: bedrock.create_prompt_router(clientRequestToken=fresh_token, **request))
    expected = ("ConflictException", f"A router named {name} already exists: {router_id}.")
    assert got == expected, f"identical input under a new token: expected {expected!r}, got {got!r}"

    deadline = time.monotonic() + 60.0
    while True:
        arns = [r["promptRouterArn"] for r in _custom_routers_named(bedrock, name)]
        if arns == [first_arn] or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert arns == [first_arn], f"expected exactly the first router under {name!r}, listed {arns!r}"

    router = bedrock.get_prompt_router(promptRouterArn=first_arn)
    assert router["routingCriteria"] == {"responseQualityDifference": 25.0}, (
        f"routingCriteria read back as {router['routingCriteria']!r}"
    )
    models = sorted(m["modelArn"] for m in router["models"])
    assert models == sorted([lite, pro]), f"models read back as {models!r}"
    assert router["fallbackModel"]["modelArn"] == lite, (
        f"fallbackModel read back as {router['fallbackModel']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
