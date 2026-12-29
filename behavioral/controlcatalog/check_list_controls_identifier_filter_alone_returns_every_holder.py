"""list-controls-identifier-filter-alone-returns-every-holder."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-controls-identifier-filter-alone-returns-every-holder"
GROUP = "filtering"
SERVICES = ["controlcatalog"]


def _listing(cc, ctx, control_filter=None) -> list:
    """All control summaries ListControls pages through for ``control_filter``."""
    request = {"MaxResults": 100}
    if control_filter is not None:
        request["Filter"] = control_filter
    found: list = []
    for page in cc.get_paginator("list_controls").paginate(**request):
        found.extend(page["Controls"])
        assert (ctx.time_left() or 900.0) > 20, "ran out of time paging ListControls"
    return found


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Filter.Implementations.Identifiers alone, with no Types, returns exactly the controls whose
    Implementation.Identifier is that value, for a Config rule ID and a Security Hub control ID.

    Reference: https://docs.aws.amazon.com/controlcatalog/latest/APIReference/API_ImplementationFilter.html
    """
    cc = ctx.client("controlcatalog")

    holders: dict = {}
    for summary in _listing(cc, ctx):
        impl = summary.get("Implementation") or {}
        if impl.get("Identifier"):
            key = (impl["Type"], impl["Identifier"])
            holders.setdefault(key, set()).add(summary["Arn"])

    wanted_types = ["AWS::Config::ConfigRule", "AWS::SecurityHub::SecurityControl"]
    for impl_type in wanted_types:
        ids = {ident: arns for (t, ident), arns in holders.items() if t == impl_type}
        assert ids, f"no listed control of type {impl_type!r} carries an Implementation.Identifier"
        # Prefer an identifier more than one control shares, so the filter must return them all.
        identifier = sorted(ids, key=lambda i: (-len(ids[i]), i))[0]
        expected = {
            arn for (t, ident), arns in holders.items() if ident == identifier for arn in arns
        }

        matched = _listing(cc, ctx, {"Implementations": {"Identifiers": [identifier]}})
        got = [s["Arn"] for s in matched]
        assert len(got) == len(set(got)), f"Identifiers=[{identifier!r}] listed an ARN twice: {got!r}"
        assert set(got) == expected, (
            f"Identifiers=[{identifier!r}] returned {sorted(got)!r}, expected the "
            f"{len(expected)} controls carrying it: {sorted(expected)!r}"
        )
        off = [
            s.get("Implementation")
            for s in matched
            if (s.get("Implementation") or {}).get("Identifier") != identifier
        ]
        assert not off, f"Identifiers=[{identifier!r}] returned implementations {off!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
