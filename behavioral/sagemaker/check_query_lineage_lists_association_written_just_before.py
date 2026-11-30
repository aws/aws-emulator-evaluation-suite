"""query-lineage-lists-association-written-just-before."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-lineage-lists-association-written-just-before"
GROUP = "lineage"
SERVICES = ["sagemaker"]

_SETTLE_S = 120.0
_CONTEXT_TYPE = "sim2real-stage"
_ARTIFACT_TYPE = "sim2real-dataset"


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


def _query(sm, start: str, direction: str) -> dict:
    return sm.query_lineage(
        StartArns=[start], Direction=direction, IncludeEdges=True, MaxDepth=1, MaxResults=50
    )


def _until(fn, done, what: str):
    """Poll ``fn`` until ``done(result)``; raise naming ``what`` and the last result."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {_SETTLE_S}s; last answer {result!r}")
        time.sleep(2)


def _arns(resp: dict) -> set[str]:
    return {v["Arn"] for v in resp["Vertices"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """QueryLineage reflects an association written just before: the destination appears among the
    source's descendants with the edge's type, the source among the destination's ascendants, and
    both leave once the association is deleted.
    """
    sm = ctx.client("sagemaker")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    run_id = ctx.unique_name("ql-")

    artifact_arn = sm.create_artifact(
        ArtifactName=f"{run_id}-in",
        ArtifactType=_ARTIFACT_TYPE,
        Source={"SourceUri": f"urn:sim2real:{run_id}:input"},
        Tags=tag,
    )["ArtifactArn"]
    ctx.on_cleanup(
        _teardown(lambda: sm.delete_artifact(ArtifactArn=artifact_arn), "ResourceNotFound")
    )
    context_name = f"{run_id}-ctx"
    context_arn = sm.create_context(
        ContextName=context_name,
        ContextType=_CONTEXT_TYPE,
        Source={"SourceUri": f"urn:sim2real:{run_id}"},
        Tags=tag,
    )["ContextArn"]
    ctx.on_cleanup(
        _teardown(lambda: sm.delete_context(ContextName=context_name), "ResourceNotFound")
    )

    before = _query(sm, artifact_arn, "Descendants")
    assert context_arn not in _arns(before), (
        f"the context is a descendant before any association exists: {before['Vertices']!r}"
    )

    sm.add_association(
        SourceArn=artifact_arn, DestinationArn=context_arn, AssociationType="ContributedTo"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_association(SourceArn=artifact_arn, DestinationArn=context_arn),
            "ResourceNotFound",
        )
    )

    down = _until(
        lambda: _query(sm, artifact_arn, "Descendants"),
        lambda r: context_arn in _arns(r),
        "the new association's destination never appeared among the source's descendants",
    )
    vertex = next(v for v in down["Vertices"] if v["Arn"] == context_arn)
    assert (vertex["LineageType"], vertex["Type"]) == ("Context", _CONTEXT_TYPE), (
        f"the destination vertex is {vertex!r}, expected LineageType 'Context' and Type "
        f"{_CONTEXT_TYPE!r}"
    )
    edges = {(e["SourceArn"], e["DestinationArn"], e["AssociationType"]) for e in down["Edges"]}
    assert (artifact_arn, context_arn, "ContributedTo") in edges, (
        f"the descendant query's edges {sorted(e[2] for e in edges)!r} lack the ContributedTo "
        f"edge from the artifact to the context"
    )

    up = _until(
        lambda: _query(sm, context_arn, "Ascendants"),
        lambda r: artifact_arn in _arns(r),
        "the association's source never appeared among the destination's ascendants",
    )
    source = next(v for v in up["Vertices"] if v["Arn"] == artifact_arn)
    assert (source["LineageType"], source["Type"]) == ("Artifact", _ARTIFACT_TYPE), (
        f"the source vertex is {source!r}, expected LineageType 'Artifact' and Type "
        f"{_ARTIFACT_TYPE!r}"
    )

    sm.delete_association(SourceArn=artifact_arn, DestinationArn=context_arn)
    _until(
        lambda: _query(sm, artifact_arn, "Descendants"),
        lambda r: context_arn not in _arns(r),
        "the context stayed among the artifact's descendants after the association was deleted",
    )
    _until(
        lambda: _query(sm, context_arn, "Ascendants"),
        lambda r: artifact_arn not in _arns(r),
        "the artifact stayed among the context's ascendants after the association was deleted",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
