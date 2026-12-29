"""list-controls-governed-provider-filter-omits-no-governing-control."""
from __future__ import annotations

import string

from behavioral_harness import tags

CHECK = "list-controls-governed-provider-filter-omits-no-governing-control"
GROUP = "filtering"
SERVICES = ["controlcatalog"]


def _catalog(cc, ctx, control_filter=None) -> dict:
    """Every control summary ListControls yields for ``control_filter``, keyed by ARN."""
    request = {"MaxResults": 100}
    if control_filter is not None:
        request["Filter"] = control_filter
    by_arn: dict = {}
    for page in cc.get_paginator("list_controls").paginate(**request):
        for summary in page["Controls"]:
            assert summary["Arn"] not in by_arn, f"{summary['Arn']!r} was listed twice"
            by_arn[summary["Arn"]] = summary
        assert (ctx.time_left() or 900.0) > 20, "ran out of time paging ListControls"
    return by_arn


def _unused_provider(seen: set) -> str:
    """A pattern-valid provider name ([A-Z]{2,64}) that no listed control names."""
    for first in string.ascii_uppercase[::-1]:
        for second in string.ascii_uppercase[::-1]:
            candidate = f"{first}{second}QPROVIDER"
            if candidate not in seen:
                return candidate
    raise AssertionError(f"every candidate provider name is in use: {sorted(seen)!r}")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A GovernedProviders filter returns every control that lists the provider and nothing else,
    each summary unchanged from the unfiltered listing; a provider no control names returns none.

    Reference: https://docs.aws.amazon.com/controlcatalog/latest/APIReference/API_ControlFilter.html
    """
    cc = ctx.client("controlcatalog")

    everything = _catalog(cc, ctx)
    assert everything, "an unfiltered ListControls returned no controls"

    tally: dict = {}
    for summary in everything.values():
        for provider in summary.get("GovernedProviders") or []:
            tally[provider] = tally.get(provider, 0) + 1
    assert tally, "no listed control names a governed provider"
    provider = sorted(tally, key=lambda p: (-tally[p], p))[0]

    governing = {arn for arn, s in everything.items() if provider in (s.get("GovernedProviders") or [])}
    narrowed = _catalog(cc, ctx, {"GovernedProviders": [provider]})

    missing = sorted(governing - set(narrowed))
    extra = sorted(set(narrowed) - governing)
    assert not missing, (
        f"GovernedProviders=[{provider!r}] left out {len(missing)} controls that list it, "
        f"first {missing[:3]!r}"
    )
    assert not extra, (
        f"GovernedProviders=[{provider!r}] returned {len(extra)} controls that do not list it, "
        f"first {extra[:3]!r}"
    )

    changed = sorted(arn for arn, s in narrowed.items() if s != everything[arn])
    assert not changed, (
        f"{len(changed)} summaries differ between the filtered and unfiltered listings, "
        f"first {changed[:1]!r}: {narrowed[changed[0]]!r} vs {everything[changed[0]]!r}"
    )

    absent = _unused_provider(set(tally))
    unmatched = cc.list_controls(MaxResults=100, Filter={"GovernedProviders": [absent]})
    assert unmatched["Controls"] == [], (
        f"GovernedProviders=[{absent!r}], which no control lists, returned "
        f"{[c['Arn'] for c in unmatched['Controls']][:3]!r}"
    )
    assert not unmatched.get("NextToken"), (
        f"an empty filtered result carried NextToken {unmatched.get('NextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
