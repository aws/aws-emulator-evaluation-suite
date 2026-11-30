"""query-lineage-unissued-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-lineage-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["sagemaker"]

#: A token-shaped string QueryLineage never handed out, long enough to pass its length rule.
_NOT_ISSUED = "c2ltMnJlYWwtbGluZWFnZS1xdWVyeS10b2tlbi10aGF0LXdhcy1uZXZlci1pc3N1ZWQ"


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _quiet(fn, code: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _context(ctx, sm, role: str) -> str:
    name = ctx.unique_name(f"sim2real-ql-{role}-")
    arn = sm.create_context(
        ContextName=name, ContextType="sim2real-lineage",
        Source={"SourceUri": f"sim2real://{name}"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ContextArn"]
    ctx.on_cleanup(_quiet(lambda n=name: sm.delete_context(ContextName=n), "ResourceNotFound"))
    return arn


def _descendants(sm, start: str, **extra) -> dict:
    return sm.query_lineage(StartArns=[start], Direction="Descendants", IncludeEdges=True,
                            MaxDepth=1, **extra)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """QueryLineage refuses a NextToken it never issued with ValidationException, while the token
    it issued for a MaxResults=1 page continues the traversal to both associated contexts."""
    sm = ctx.client("sagemaker")
    root = _context(ctx, sm, "root")
    children = {_context(ctx, sm, "left"), _context(ctx, sm, "right")}
    for child in sorted(children):
        sm.add_association(SourceArn=root, DestinationArn=child, AssociationType="ContributedTo")
        ctx.on_cleanup(_quiet(
            lambda c=child: sm.delete_association(SourceArn=root, DestinationArn=c),
            "ResourceNotFound"))

    deadline = time.monotonic() + 60.0
    while True:
        found = {v["Arn"] for v in _descendants(sm, root)["Vertices"]}
        # Associations just added may take a moment to be traversable.
        if children <= found or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert children <= found, (
        f"QueryLineage from the root returned {len(children & found)} of its 2 associated contexts"
    )

    first = _descendants(sm, root, MaxResults=1)
    issued = first.get("NextToken")
    assert issued, (
        f"a MaxResults=1 page of a two-context traversal held {len(first['Vertices'])} vertices "
        "and no NextToken"
    )

    code, message = _refused(lambda: _descendants(sm, root, MaxResults=1, NextToken=_NOT_ISSUED))
    assert (code, message) == ("ValidationException", "Invalid parameter: NextToken."), (
        f"QueryLineage with a NextToken it never issued gave {(code, message)!r}"
    )

    on_first = {v["Arn"] for v in first["Vertices"]}
    missing = children - on_first
    assert missing, "a MaxResults=1 page already held both associated contexts beside its NextToken"
    continued: set[str] = set()
    token = issued
    for _ in range(5):
        if not token:
            break
        page = _descendants(sm, root, MaxResults=1, NextToken=token)
        continued |= {v["Arn"] for v in page["Vertices"]}
        token = page.get("NextToken")
    assert not token, "the issued NextToken chain did not end within 5 MaxResults=1 pages"
    assert missing <= continued, (
        f"the pages after the issued NextToken returned {len(missing & continued)} of the "
        f"{len(missing)} associated contexts the first page left out"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
