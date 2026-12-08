"""list-release-labels-application-filter-selects-releases-that-ship-it."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-release-labels-application-filter-selects-releases-that-ship-it"
GROUP = "filtering"
SERVICES = ["emr"]

# Trino first ships part-way through the emr-6 releases, so the filter splits that family in two;
# the family is small enough to describe every label in it.
_APP = "Trino"
_FAMILY = "emr-6"


def _all_labels(emr, filters: dict) -> list[str]:
    """Every release label ListReleaseLabels returns for ``filters``, following NextToken."""
    labels: list[str] = []
    kwargs: dict = {"Filters": filters}
    for _ in range(50):
        page = emr.list_release_labels(**kwargs)
        labels.extend(page["ReleaseLabels"])
        token = page.get("NextToken")
        if not token:
            return labels
        kwargs["NextToken"] = token
    raise AssertionError("ListReleaseLabels did not finish within 50 pages")


def _app_names(emr, label: str) -> set[str]:
    """The application names DescribeReleaseLabel reports for ``label``."""
    names: set[str] = set()
    kwargs: dict = {"ReleaseLabel": label}
    for _ in range(20):
        page = emr.describe_release_label(**kwargs)
        assert page["ReleaseLabel"] == label, f"described {page['ReleaseLabel']!r}, asked {label!r}"
        names.update(a["Name"] for a in page.get("Applications", []))
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token
    raise AssertionError(f"DescribeReleaseLabel {label} did not finish within 20 pages")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Within one release family, the ListReleaseLabels Application filter keeps exactly the
    labels whose DescribeReleaseLabel lists the app, every label in the family described.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_ListReleaseLabels.html
    """
    emr = ctx.client("emr")

    family = _all_labels(emr, {"Prefix": _FAMILY})
    filtered = _all_labels(emr, {"Prefix": _FAMILY, "Application": _APP})
    assert len(set(family)) == len(family), f"the {_FAMILY} listing repeated a label"
    assert all(label.startswith(_FAMILY) for label in family), (
        f"the {_FAMILY} prefix listing returned {family!r}"
    )
    assert len(set(filtered)) == len(filtered), f"the {_APP} filter repeated a label"

    shipping = set()
    for label in family:
        names = _app_names(emr, label)
        assert names, f"DescribeReleaseLabel {label} listed no applications at all"
        if _APP in names:
            shipping.add(label)
    assert shipping and shipping != set(family), (
        f"{len(shipping)} of {len(family)} {_FAMILY} labels ship {_APP}; the family must split"
    )
    kept_without = sorted(set(filtered) - shipping)
    assert not kept_without, f"the {_APP} filter kept labels that do not ship it: {kept_without!r}"
    missed = sorted(shipping - set(filtered))
    assert not missed, f"the {_APP} filter dropped labels that ship it: {missed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
