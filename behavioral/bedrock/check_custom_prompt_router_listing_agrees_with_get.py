"""custom-prompt-router-listing-agrees-with-get."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-prompt-router-listing-agrees-with-get"
GROUP = "relation"
SERVICES = ["bedrock"]

_SHARED_FIELDS = (
    "createdAt",
    "description",
    "fallbackModel",
    "models",
    "promptRouterArn",
    "promptRouterName",
    "routingCriteria",
    "status",
    "type",
    "updatedAt",
)


def _gone_ok(undo, *not_found: str):
    """Run ``undo`` at cleanup; only the named not-found codes count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return runner


def _custom_routers(bedrock) -> list:
    found: list = []
    kwargs = {"type": "custom", "maxResults": 100}
    for _ in range(50):
        page = bedrock.list_prompt_routers(**kwargs)
        found.extend(page["promptRouterSummaries"])
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token
    raise AssertionError("ListPromptRouters kept returning nextToken after 50 pages")


def _summary_for(bedrock, arn: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        hits = [r for r in _custom_routers(bedrock) if r["promptRouterArn"] == arn]
        if hits:
            assert len(hits) == 1, f"the router was listed {len(hits)} times, expected once"
            return hits[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"the created router never appeared in the listing in {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A custom prompt router's ListPromptRouters summary and its GetPromptRouter answer carry
    identical values for every field the two share, and both reflect what the create set.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-router-rel-")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    description = "nova lite and pro router"

    arn = bedrock.create_prompt_router(
        promptRouterName=name,
        description=description,
        models=[{"modelArn": lite}, {"modelArn": pro}],
        fallbackModel={"modelArn": lite},
        routingCriteria={"responseQualityDifference": 25.0},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["promptRouterArn"]
    ctx.on_cleanup(
        _gone_ok(
            lambda a=arn: bedrock.delete_prompt_router(promptRouterArn=a),
            "ResourceNotFoundException",
        )
    )
    arn_shape = re.compile(
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:prompt-router/[a-z0-9]{{12}}"
    )
    assert arn_shape.fullmatch(arn), (
        f"CreatePromptRouter returned a {len(arn)}-char ARN not shaped as a prompt router's"
    )

    got = bedrock.get_prompt_router(promptRouterArn=arn)
    assert got["promptRouterName"] == name, f"Get returned name {got['promptRouterName']!r}"
    assert got["description"] == description, f"Get returned description {got.get('description')!r}"
    assert got["type"] == "custom", f"Get returned type {got['type']!r}, expected custom"
    assert got["status"] == "AVAILABLE", f"Get returned status {got['status']!r}"
    assert sorted(m["modelArn"] for m in got["models"]) == sorted([lite, pro]), (
        f"Get returned models {got['models']!r}"
    )
    assert got["fallbackModel"]["modelArn"] == lite, f"Get returned fallback {got['fallbackModel']!r}"
    assert got["routingCriteria"] == {"responseQualityDifference": 25.0}, (
        f"Get returned routing criteria {got['routingCriteria']!r}"
    )

    item = _summary_for(bedrock, arn)
    missing = [f for f in _SHARED_FIELDS if f not in item or f not in got]
    assert not missing, f"fields absent from the summary or the Get answer: {missing!r}"
    differing = {f: (item[f], got[f]) for f in _SHARED_FIELDS if item[f] != got[f]}
    assert not differing, f"summary and Get disagree as (listed, got): {differing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
