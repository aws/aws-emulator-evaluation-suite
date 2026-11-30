"""list-assets-cursor-walk-yields-each-stored-asset-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-cursor-walk-yields-each-stored-asset-once"
GROUP = "pagination"
SERVICES = ["devops-agent"]

_LABELS = ("north", "south", "east")


def _teardown(undo, *not_found: str):
    """Run undo(); only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(client, space, **filters):
    """Each page of ListAssets at one item per page, following nextToken to the last page."""
    pages, cursor = [], None
    while len(pages) < 40:
        extra = dict(filters, nextToken=cursor) if cursor else dict(filters)
        reply = client.list_assets(agentSpaceId=space, maxResults=1, **extra)
        pages.append(reply["items"])
        cursor = reply.get("nextToken")
        if cursor is None:
            return pages
    raise AssertionError("ListAssets kept issuing a nextToken for 40 one-item pages")


def _converged(client, space, wanted, **filters):
    """Pages of a walk that includes every wanted id; new assets may surface late."""
    for attempt in range(6):
        pages = _pages(client, space, **filters)
        seen = {a["assetId"] for page in pages for a in page}
        if wanted <= seen:
            return pages
        time.sleep(2 ** attempt)
    raise AssertionError(f"{len(wanted - seen)} of {len(wanted)} stored assets never listed")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Following ListAssets' nextToken one item at a time visits every asset the check stored
    exactly once and ends on a page without a token; an assetType filter lists the stored assets
    of that type and none of the other type.
    """
    client = ctx.client("devops-agent")
    space = client.create_agent_space(
        name=ctx.unique_name("sim2real-asset-walk-"), tags={"sim2real": CHECK}
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda s=space: client.delete_agent_space(agentSpaceId=s),
                             "ResourceNotFoundException"))

    stored = {"artifact": set(), "attachment": set()}
    for label in _LABELS:
        made = client.create_asset(
            agentSpaceId=space, assetType="artifact",
            metadata={"title": f"walk {label}", "description": f"cursor walk member {label}"},
            content={"file": {"path": f"{label}.json", "body": {"text": f"{{\"side\": \"{label}\"}}"}}},
        )["asset"]
        ctx.on_cleanup(_teardown(
            lambda s=space, a=made["assetId"]: client.delete_asset(agentSpaceId=s, assetId=a),
            "ResourceNotFoundException"))
        stored["artifact"].add(made["assetId"])
    for label in _LABELS[:2]:
        note = f"notes from {label}"
        made = client.create_asset(
            agentSpaceId=space, assetType="attachment",
            metadata={"filename": f"{label}-notes.txt", "extension": "txt",
                      "size": len(note.encode())},
            content={"file": {"path": f"{label}-notes.txt", "body": {"text": note}}},
        )["asset"]
        ctx.on_cleanup(_teardown(
            lambda s=space, a=made["assetId"]: client.delete_asset(agentSpaceId=s, assetId=a),
            "ResourceNotFoundException"))
        stored["attachment"].add(made["assetId"])
    mine = stored["artifact"] | stored["attachment"]

    pages = _converged(client, space, mine)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"maxResults=1 pages held {oversized} items"
    walked = [a["assetId"] for p in pages for a in p]
    repeats = len(walked) - len(set(walked))
    assert repeats == 0, f"the cursor walk repeated {repeats} of {len(walked)} listed ids"

    for kind, other in (("artifact", "attachment"), ("attachment", "artifact")):
        typed = _converged(client, space, stored[kind], assetType=kind)
        kinds = {a["assetType"] for p in typed for a in p}
        assert kinds == {kind}, f"assetType={kind} walk listed types {sorted(kinds)!r}"
        typed_ids = [a["assetId"] for p in typed for a in p]
        assert len(typed_ids) == len(set(typed_ids)), f"{kind} walk repeated ids: {len(typed_ids)}"
        leaked = stored[other] & set(typed_ids)
        assert not leaked, f"assetType={kind} walk listed {len(leaked)} stored {other} assets"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
