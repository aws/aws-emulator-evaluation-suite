"""list-recipes-domain-filter-partitions-catalog."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-recipes-domain-filter-partitions-catalog"
GROUP = "recipes"
SERVICES = ["personalize"]

_DOMAINS = ("ECOMMERCE", "VIDEO_ON_DEMAND")


def _recipes_by_arn(p, **filters) -> dict[str, dict]:
    """Recipe summaries keyed by ARN for one ListRecipes query, every page read."""
    out, kwargs = {}, dict(filters, maxResults=25)
    while True:
        page = p.list_recipes(**kwargs)
        for r in page["recipes"]:
            out[r["recipeArn"]] = r
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRecipes filtered by domain returns exactly the unfiltered recipes of that domain, so the
    domain filters are disjoint and the custom recipes, which have no domain, appear in neither.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_ListRecipes.html
    """
    p = ctx.client("personalize")
    everything = _recipes_by_arn(p)
    assert everything, "unfiltered ListRecipes returned no recipes"

    seen: set[str] = set()
    for domain in _DOMAINS:
        filtered = _recipes_by_arn(p, domain=domain)
        assert filtered, f"ListRecipes(domain={domain!r}) returned no recipes"
        wrong = {a: r.get("domain") for a, r in filtered.items() if r.get("domain") != domain}
        assert not wrong, f"ListRecipes(domain={domain!r}) returned recipes of other domains: {wrong!r}"
        expected = {a for a, r in everything.items() if r.get("domain") == domain}
        assert set(filtered) == expected, (
            f"ListRecipes(domain={domain!r}) gave {sorted(filtered)!r}; the unfiltered listing "
            f"holds {sorted(expected)!r} for that domain"
        )
        overlap = seen & set(filtered)
        assert not overlap, f"recipes listed under more than one domain: {sorted(overlap)!r}"
        seen |= set(filtered)

    custom = {a for a, r in everything.items() if "domain" not in r}
    assert custom, f"no recipe without a domain in the unfiltered listing: {sorted(everything)!r}"
    assert not custom & seen, f"domainless recipes returned by a domain filter: {sorted(custom & seen)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
