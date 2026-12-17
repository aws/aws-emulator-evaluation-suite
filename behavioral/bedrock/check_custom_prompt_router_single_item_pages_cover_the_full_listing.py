"""custom-prompt-router-single-item-pages-cover-the-full-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-prompt-router-single-item-pages-cover-the-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock"]

_ROUTERS = 3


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


def _pages(bedrock, page_size=None) -> list:
    """Every page of the custom-router listing, each as its list of ARNs."""
    pages: list = []
    kwargs: dict = {"type": "custom"}
    if page_size is not None:
        kwargs["maxResults"] = page_size
    for _ in range(60):
        page = bedrock.list_prompt_routers(**kwargs)
        pages.append([r["promptRouterArn"] for r in page["promptRouterSummaries"]])
        token = page.get("nextToken")
        if not token:
            return pages
        kwargs["nextToken"] = token
    raise AssertionError("ListPromptRouters kept returning nextToken after 60 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPromptRouters paged one router at a time yields pages whose concatenation lists every
    custom router exactly once and is the same set an unpaged listing returns, the check's own
    routers among them.
    """
    bedrock = ctx.client("bedrock")
    lite = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-lite-v1:0"
    pro = f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.nova-pro-v1:0"
    arn_shape = re.compile(
        rf"arn:aws:bedrock:{re.escape(ctx.region)}:[0-9]{{12}}:prompt-router/[a-z0-9]{{12}}"
    )

    own: set = set()
    for i in range(_ROUTERS):
        arn = bedrock.create_prompt_router(
            promptRouterName=ctx.unique_name(f"sim2real-router-pg{i}-"),
            models=[{"modelArn": lite}, {"modelArn": pro}],
            fallbackModel={"modelArn": pro},
            routingCriteria={"responseQualityDifference": 10.0 + 5 * i},
            tags=[{"key": "sim2real", "value": CHECK}],
        )["promptRouterArn"]
        ctx.on_cleanup(
            _gone_ok(
                lambda a=arn: bedrock.delete_prompt_router(promptRouterArn=a),
                "ResourceNotFoundException",
            )
        )
        assert arn_shape.fullmatch(arn), (
            f"CreatePromptRouter returned a {len(arn)}-char ARN not shaped as a prompt router's"
        )
        own.add(arn)

    # The paged walk is compared with an unpaged listing that reads the same set before and after
    # it, so a router another caller adds or deletes meanwhile cannot decide the outcome.
    deadline = time.monotonic() + 60
    while True:
        unpaged = [a for page in _pages(bedrock) for a in page]
        if own <= set(unpaged):
            pages = _pages(bedrock, page_size=1)
            after = [a for page in _pages(bedrock) for a in page]
            if set(after) == set(unpaged):
                break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"in 60s the unpaged listing never held all {_ROUTERS} created routers "
                "with the same set before and after a paged walk"
            )
        time.sleep(2)
    assert len(unpaged) == len(set(unpaged)), (
        f"the unpaged listing held {len(unpaged)} entries for {len(set(unpaged))} routers"
    )

    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"pages of size 1 returned {oversized!r} items"
    joined = [a for page in pages for a in page]
    assert len(joined) == len(set(joined)), (
        f"a router appeared on more than one page: {len(joined)} entries, "
        f"{len(set(joined))} distinct"
    )
    assert set(joined) == set(unpaged), (
        f"the pages held {len(set(joined) - set(unpaged))} routers the unpaged listing lacks and "
        f"lacked {len(set(unpaged) - set(joined))} it holds"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
