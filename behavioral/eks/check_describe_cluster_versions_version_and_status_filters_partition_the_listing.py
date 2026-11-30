"""describe-cluster-versions-version-and-status-filters-partition-the-listing."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-cluster-versions-version-and-status-filters-partition-the-listing"
GROUP = "version-catalogue"
SERVICES = ["eks"]

_FIELDS = ("clusterVersion", "versionStatus", "defaultVersion", "kubernetesPatchVersion",
           "endOfStandardSupportDate", "endOfExtendedSupportDate")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeClusterVersions' clusterVersions filter returns exactly the named listing entries, and its
    STANDARD_SUPPORT and EXTENDED_SUPPORT filters split the default listing into two disjoint halves.

    A caller picks the Kubernetes version to install an add-on for from these filtered answers.
    """
    eks = ctx.client("eks")
    full = {v["clusterVersion"]: v for v in _walk(eks)}
    assert len(full) >= 2, f"the default listing names {sorted(full)!r}; two versions are needed"
    names = sorted(full, key=_version_key)
    lo, hi = names[0], names[-1]

    one = _walk(eks, clusterVersions=[hi])
    assert [_project(v) for v in one] == [_project(full[hi])], (
        f"clusterVersions=[{hi!r}] returned {[_project(v) for v in one]!r}; the listing's entry is "
        f"{_project(full[hi])!r}"
    )
    two = _walk(eks, clusterVersions=[lo, hi])
    assert sorted(v["clusterVersion"] for v in two) == sorted([lo, hi]), (
        f"clusterVersions=[{lo!r}, {hi!r}] returned {sorted(v['clusterVersion'] for v in two)!r}"
    )

    standard = _walk(eks, versionStatus="STANDARD_SUPPORT")
    extended = _walk(eks, versionStatus="EXTENDED_SUPPORT")
    assert {v["versionStatus"] for v in standard} <= {"STANDARD_SUPPORT"}, (
        f"versionStatus=STANDARD_SUPPORT returned statuses {sorted({v['versionStatus'] for v in standard})!r}"
    )
    assert {v["versionStatus"] for v in extended} <= {"EXTENDED_SUPPORT"}, (
        f"versionStatus=EXTENDED_SUPPORT returned statuses {sorted({v['versionStatus'] for v in extended})!r}"
    )
    std_names = {v["clusterVersion"] for v in standard}
    ext_names = {v["clusterVersion"] for v in extended}
    assert std_names, "versionStatus=STANDARD_SUPPORT returned no version"
    assert not std_names & ext_names, f"versions under both statuses: {sorted(std_names & ext_names)!r}"
    assert std_names | ext_names == set(full), (
        f"the two status filters cover {sorted(std_names | ext_names)!r}; the listing is {sorted(full)!r}"
    )
    want_std = {n for n, v in full.items() if v["versionStatus"] == "STANDARD_SUPPORT"}
    assert std_names == want_std, (
        f"STANDARD_SUPPORT filter returned {sorted(std_names)!r}; the listing marks {sorted(want_std)!r}"
    )


def _walk(eks, **kwargs) -> list[dict]:
    """Every clusterVersions entry for these filters, following nextToken."""
    out: list[dict] = []
    while True:
        page = eks.describe_cluster_versions(**kwargs)
        out.extend(page["clusterVersions"])
        if not page.get("nextToken"):
            return out
        kwargs["nextToken"] = page["nextToken"]


def _project(entry: dict) -> tuple:
    """The fields a filtered entry must share with the unfiltered one."""
    return tuple(entry.get(k) for k in _FIELDS)


def _version_key(v: str) -> tuple:
    """Numeric sort key for a version string such as '1.33'."""
    return tuple(int(p) if p.isdigit() else 0 for p in v.split("."))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
