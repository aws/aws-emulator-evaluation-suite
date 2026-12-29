"""list-controls-without-filter-equals-union-of-type-filters."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-controls-without-filter-equals-union-of-type-filters"
GROUP = "filtering"
SERVICES = ["controlcatalog"]


def _arns(cc, ctx, control_filter=None) -> list:
    """The ARNs of every control ListControls pages through for ``control_filter``."""
    request = {"MaxResults": 100}
    if control_filter is not None:
        request["Filter"] = control_filter
    out: list = []
    for page in cc.get_paginator("list_controls").paginate(**request):
        out.extend((s["Arn"], (s.get("Implementation") or {}).get("Type")) for s in page["Controls"])
        assert (ctx.time_left() or 900.0) > 20, "ran out of time paging ListControls"
    return out


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no Filter, ListControls returns every control: the unfiltered set is exactly the
    disjoint union of what each implementation-type filter returns, plus any untyped controls.

    Reference: https://docs.aws.amazon.com/controlcatalog/latest/APIReference/API_ListControls.html
    """
    cc = ctx.client("controlcatalog")

    unfiltered = _arns(cc, ctx)
    assert unfiltered, "ListControls with no Filter returned no controls"
    every = {arn for arn, _ in unfiltered}
    assert len(every) == len(unfiltered), "the unfiltered listing repeated an ARN"
    types = sorted({t for _, t in unfiltered if t})
    assert len(types) >= 2, f"expected controls of several implementation types, saw {types!r}"

    covered: dict = {}
    for impl_type in types:
        part = _arns(cc, ctx, {"Implementations": {"Types": [impl_type]}})
        wrong = sorted({t for _, t in part if t != impl_type}, key=str)
        assert not wrong, f"Types=[{impl_type!r}] returned controls of types {wrong!r}"
        for arn, _ in part:
            assert arn not in covered, (
                f"{arn!r} was returned for both {covered[arn]!r} and {impl_type!r}"
            )
            covered[arn] = impl_type

    untyped = {arn for arn, t in unfiltered if not t}
    reached = set(covered) | untyped
    only_filtered = sorted(reached - every)
    only_unfiltered = sorted(every - reached)
    assert not only_filtered, (
        f"{len(only_filtered)} controls a type filter returned are absent from the unfiltered "
        f"listing, first {only_filtered[:3]!r}"
    )
    assert not only_unfiltered, (
        f"{len(only_unfiltered)} typed controls in the unfiltered listing came back from no type "
        f"filter, first {only_unfiltered[:3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
