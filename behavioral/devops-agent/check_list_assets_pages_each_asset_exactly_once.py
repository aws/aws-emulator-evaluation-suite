"""list-assets-pages-each-asset-exactly-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-pages-each-asset-exactly-once"
GROUP = "asset-listing"
SERVICES = ["devops-agent"]

PAGE_SIZE = 2
ARTIFACT_COUNT = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(client, space_id: str, page_size: int) -> list[list[str]]:
    """Every page of ListAssets at ``page_size``, following nextToken until a page carries none."""
    pages: list[list[str]] = []
    token = None
    for _ in range(50):
        kwargs = {"agentSpaceId": space_id, "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = client.list_assets(**kwargs)
        pages.append([item["assetId"] for item in resp["items"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListAssets still returned a nextToken after {len(pages)} pages")


def _wait_listed(client, space_id: str, wanted: set[str], budget_s: float = 60.0) -> list[list[str]]:
    """Walk the pages until every id in ``wanted`` is listed; a list-after-write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = _walk(client, space_id, PAGE_SIZE)
        seen = {asset_id for page in pages for asset_id in page}
        if wanted <= seen:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(wanted - seen)} of {len(wanted)} created assets never appeared in ListAssets"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets walked with a small maxResults returns the next page for each nextToken until the
    last page has none, listing each asset exactly once and never more than maxResults per page.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-behav-pages-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    created: set[str] = set()
    for n in range(ARTIFACT_COUNT):
        asset_id = client.create_asset(
            agentSpaceId=space_id, assetType="artifact",
            metadata={"title": f"paged artifact {n}", "description": "one of several listed in pages"},
            content={"file": {"path": f"record-{n}.json", "body": {"text": json.dumps({"n": n})}}},
        )["asset"]["assetId"]
        ctx.on_cleanup(_teardown(lambda a=asset_id: client.delete_asset(agentSpaceId=space_id, assetId=a),
                                 "ResourceNotFoundException"))
        created.add(asset_id)
    assert len(created) == ARTIFACT_COUNT, f"CreateAsset returned {len(created)} distinct ids for {ARTIFACT_COUNT} assets"

    pages = _wait_listed(client, space_id, created)
    flat = [asset_id for page in pages for asset_id in page]

    oversized = [len(page) for page in pages if len(page) > PAGE_SIZE]
    assert not oversized, f"pages held {oversized} items with maxResults={PAGE_SIZE}"
    repeated = sorted({a for a in flat if flat.count(a) > 1})
    assert not repeated, f"{len(repeated)} asset(s) were listed on more than one page"
    own_counts = sorted(flat.count(a) for a in created)
    assert own_counts == [1] * ARTIFACT_COUNT, f"each created asset should be listed once, counts were {own_counts!r}"
    expected_pages = -(-len(flat) // PAGE_SIZE)
    assert len(pages) >= expected_pages, (
        f"{len(flat)} assets fit in {len(pages)} pages of at most {PAGE_SIZE}; expected at least {expected_pages}"
    )

    whole = client.list_assets(agentSpaceId=space_id, maxResults=100)
    assert "nextToken" not in whole, f"a single page of 100 left a nextToken over {len(whole['items'])} items"
    whole_ids = sorted(item["assetId"] for item in whole["items"])
    assert whole_ids == sorted(flat), (
        f"one page of 100 listed {len(whole_ids)} assets, the {PAGE_SIZE}-item walk listed {len(flat)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
