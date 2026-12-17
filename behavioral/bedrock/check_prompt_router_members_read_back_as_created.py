"""prompt-router-members-read-back-as-created."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prompt-router-members-read-back-as-created"
GROUP = "representation"
SERVICES = ["bedrock"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _custom_summaries(bedrock) -> dict[str, dict]:
    """Every custom router summary in the Region, keyed by ARN, following nextToken."""
    found: dict[str, dict] = {}
    kwargs = {"type": "custom", "maxResults": 50}
    while True:
        page = bedrock.list_prompt_routers(**kwargs)
        for summary in page.get("promptRouterSummaries", []):
            found[summary["promptRouterArn"]] = summary
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _listed_with(bedrock, arns: list[str], budget_s: float = 60.0) -> dict[str, dict]:
    """Custom router summaries, polled until every one of ``arns`` is listed or the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _custom_summaries(bedrock)
        if all(arn in found for arn in arns) or time.monotonic() >= deadline:
            return found
        time.sleep(2)


def _members(view: dict) -> dict:
    return {
        "promptRouterName": view.get("promptRouterName"),
        "description": view.get("description"),
        "fallbackModel": view.get("fallbackModel", {}).get("modelArn"),
        "models": sorted(m["modelArn"] for m in view.get("models", [])),
        "responseQualityDifference": view.get("routingCriteria", {}).get("responseQualityDifference"),
        "type": view.get("type"),
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two custom prompt routers made with different descriptions, fallback models and quality
    thresholds each read back, through GetPromptRouter and ListPromptRouters, with its own values.
    """
    bedrock = ctx.client("bedrock")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    specs = [
        {
            "promptRouterName": ctx.unique_name("sim2real-pr-low-"),
            "description": "Short billing questions go to the lighter model",
            "fallbackModel": lite,
            "models": sorted([lite, pro]),
            "responseQualityDifference": 15.0,
            "type": "custom",
        },
        {
            "promptRouterName": ctx.unique_name("sim2real-pr-high-"),
            "description": "Contract review stays on the larger model unless quality is close",
            "fallbackModel": pro,
            "models": sorted([lite, pro]),
            "responseQualityDifference": 65.0,
            "type": "custom",
        },
    ]

    arns = []
    for spec in specs:
        created = bedrock.create_prompt_router(
            promptRouterName=spec["promptRouterName"],
            description=spec["description"],
            models=[{"modelArn": arn} for arn in spec["models"]],
            fallbackModel={"modelArn": spec["fallbackModel"]},
            routingCriteria={"responseQualityDifference": spec["responseQualityDifference"]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        router_arn = created["promptRouterArn"]
        ctx.on_cleanup(
            _teardown(
                lambda arn=router_arn: bedrock.delete_prompt_router(promptRouterArn=arn),
                "ResourceNotFoundException",
            )
        )
        arns.append(router_arn)

    assert arns[0] != arns[1], "two routers with different names were given one ARN"

    for spec, router_arn in zip(specs, arns):
        got = bedrock.get_prompt_router(promptRouterArn=router_arn)
        assert got["promptRouterArn"] == router_arn, "GetPromptRouter answered for another router"
        assert got["status"] == "AVAILABLE", f"router status {got['status']!r}, expected AVAILABLE"
        read = _members(got)
        assert read == spec, f"GetPromptRouter members {read!r} differ from what was created {spec!r}"

    listed = _listed_with(bedrock, arns)
    for spec, router_arn in zip(specs, arns):
        assert router_arn in listed, (
            f"router {spec['promptRouterName']!r} missing from ListPromptRouters(type=custom), "
            f"which listed {len(listed)} router(s)"
        )
        read = _members(listed[router_arn])
        assert read == spec, f"ListPromptRouters summary {read!r} differs from what was created {spec!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
