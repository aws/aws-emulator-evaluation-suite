"""describe-addon-versions-multi-value-types-filter-is-a-union-narrowed-by-owners."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-addon-versions-multi-value-types-filter-is-a-union-narrowed-by-owners"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_OPERATOR = "amazon-sagemaker-hyperpod-training-operator"
_SECURITY = "cert-manager"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAddonVersions with two `types` returns the union of each type's add-ons, and an added
    `owners` filter intersects that union: values in one filter are OR'd, separate filters AND'd.
    """
    eks = ctx.client("eks")
    catalog = {a["addonName"]: a for a in _walk(eks)}
    for name in (_OPERATOR, _SECURITY):
        assert name in catalog, f"the unfiltered catalog does not list {name!r}"
    t_op, t_sec = catalog[_OPERATOR].get("type"), catalog[_SECURITY].get("type")
    assert t_op and t_sec and t_op != t_sec, (
        f"the two add-ons must carry distinct types; got {t_op!r} and {t_sec!r}"
    )

    by_op = _names(_walk(eks, types=[t_op]))
    by_sec = _names(_walk(eks, types=[t_sec]))
    both = _names(_walk(eks, types=[t_op, t_sec]))
    want = {n for n, a in catalog.items() if a.get("type") in (t_op, t_sec)}
    assert by_op == {n for n, a in catalog.items() if a.get("type") == t_op}, (
        f"types=[{t_op!r}] returned {sorted(by_op)!r}"
    )
    assert both == by_op | by_sec == want, (
        f"types=[{t_op!r}, {t_sec!r}] returned {sorted(both)!r}; the union of the single-type "
        f"answers is {sorted(by_op | by_sec)!r} and the catalog's is {sorted(want)!r}"
    )
    assert both < set(catalog), "the two-type filter did not narrow the catalog"

    owner = catalog[_OPERATOR].get("owner")
    assert owner and owner != catalog[_SECURITY].get("owner"), (
        f"the two add-ons must have distinct owners; got {owner!r} and "
        f"{catalog[_SECURITY].get('owner')!r}"
    )
    anded = _names(_walk(eks, types=[t_op, t_sec], owners=[owner]))
    want_and = {n for n in want if catalog[n].get("owner") == owner}
    assert anded == want_and, (
        f"types=[{t_op!r}, {t_sec!r}] with owners=[{owner!r}] returned {sorted(anded)!r}; "
        f"expected {sorted(want_and)!r}"
    )
    assert _OPERATOR in anded and _SECURITY not in anded, (
        f"the owner filter must keep {_OPERATOR!r} and drop {_SECURITY!r}; got {sorted(anded)!r}"
    )


def _walk(eks, **kwargs) -> list[dict]:
    """Every add-on entry for these filters, following nextToken."""
    out: list[dict] = []
    while True:
        resp = eks.describe_addon_versions(**kwargs)
        out.extend(resp["addons"])
        if not resp.get("nextToken"):
            return out
        kwargs["nextToken"] = resp["nextToken"]


def _names(addons: list[dict]) -> set[str]:
    return {a["addonName"] for a in addons}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
