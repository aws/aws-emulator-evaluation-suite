"""query-lineage-next-token-walks-every-vertex-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-lineage-next-token-walks-every-vertex-once"
GROUP = "pagination"
SERVICES = ["sagemaker"]

_FANOUT = 3
_SETTLE_S = 120.0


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


def _query(sm, start: str, size: int, token: str | None) -> dict:
    kwargs = {
        "StartArns": [start],
        "Direction": "Descendants",
        "Filters": {"LineageTypes": ["Context"]},
        "MaxDepth": 1,
        "MaxResults": size,
    }
    if token is not None:
        kwargs["NextToken"] = token
    return sm.query_lineage(**kwargs)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """QueryLineage at MaxResults=1 returns a NextToken per page until the last, which has none, and
    the pages together hold each descendant of the start entity exactly once.
    """
    sm = ctx.client("sagemaker")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    run_id = ctx.unique_name("qp-")

    root = sm.create_artifact(
        ArtifactName=f"{run_id}-root",
        ArtifactType="sim2real-model",
        Source={"SourceUri": f"urn:sim2real:{run_id}:root"},
        Tags=tag,
    )["ArtifactArn"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_artifact(ArtifactArn=root), "ResourceNotFound"))

    children: set[str] = set()
    for i in range(_FANOUT):
        name = f"{run_id}-c{i}"
        arn = sm.create_context(
            ContextName=name,
            ContextType="sim2real-deployment",
            Source={"SourceUri": f"urn:sim2real:{run_id}:c{i}"},
            Tags=tag,
        )["ContextArn"]
        ctx.on_cleanup(
            _teardown(lambda n=name: sm.delete_context(ContextName=n), "ResourceNotFound")
        )
        sm.add_association(SourceArn=root, DestinationArn=arn, AssociationType="ContributedTo")
        ctx.on_cleanup(
            _teardown(
                lambda a=arn: sm.delete_association(SourceArn=root, DestinationArn=a),
                "ResourceNotFound",
            )
        )
        children.add(arn)

    # Associations reach the lineage graph after a delay; wait for all of them on one page.
    deadline = time.monotonic() + _SETTLE_S
    while True:
        whole = {v["Arn"] for v in _query(sm, root, 50, None)["Vertices"]}
        if whole == children:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"one page listed {len(whole)} context vertices, {len(whole & children)} of the "
                f"{_FANOUT} associated, after {_SETTLE_S}s"
            )
        time.sleep(2)

    pages: list[list[str]] = []
    token = None
    while True:
        resp = _query(sm, root, 1, token)
        pages.append([v["Arn"] for v in resp["Vertices"]])
        token = resp.get("NextToken")
        if not token:
            break
        assert len(pages) <= _FANOUT, (
            f"a NextToken came back after {len(pages)} pages of one vertex for {_FANOUT} "
            f"descendants; page sizes {[len(p) for p in pages]!r}"
        )

    sizes = [len(p) for p in pages]
    assert all(s <= 1 for s in sizes), f"a page exceeded MaxResults=1: sizes {sizes!r}"
    walked = [a for p in pages for a in p]
    assert len(walked) == len(set(walked)), f"a vertex repeated across pages: sizes {sizes!r}"
    assert set(walked) == children, (
        f"the pages held {len(set(walked) & children)} of the {_FANOUT} descendants and "
        f"{len(set(walked) - children)} others; page sizes {sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
