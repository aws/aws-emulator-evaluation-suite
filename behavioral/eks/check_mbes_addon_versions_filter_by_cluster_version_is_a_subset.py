"""mbes-addon-versions-filter-by-cluster-version-is-a-subset."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "mbes-addon-versions-filter-by-cluster-version-is-a-subset"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDONS = ("cert-manager", "amazon-sagemaker-hyperpod-training-operator")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The kubernetesVersion filter returns exactly the versions whose compatibilities name it,
    in newest-first order, matched per add-on rather than against EKS's cluster versions at large.
    """
    eks = ctx.client("eks")
    cluster_versions_by_addon = {}
    for name in _ADDONS:
        versions = eks.describe_addon_versions(addonName=name)["addons"][0]["addonVersions"]
        cluster_versions = sorted({c["clusterVersion"] for v in versions for c in v["compatibilities"]})
        cluster_versions_by_addon[name] = cluster_versions
        assert cluster_versions, f"{name} must name at least one compatible cluster version"
        probe = cluster_versions[len(cluster_versions) // 2]
        want = [v["addonVersion"] for v in versions
                if any(c["clusterVersion"] == probe for c in v["compatibilities"])]
        resp = eks.describe_addon_versions(addonName=name, kubernetesVersion=probe)
        got = [v["addonVersion"] for a in resp.get("addons") or [] for v in a["addonVersions"]]
        assert len(want) >= 1, f"{name} must have a version for {probe}"
        assert got == want, (
            f"{name} filtered to Kubernetes {probe} must list exactly {want!r} (newest first); got {got!r}"
        )

    # Cross-add-on specificity: a cluster version real for one add-on, but outside the other's
    # own compatibility list, must empty the other's filter -- the match is keyed to THIS add-on's
    # compatibilities, not to whether EKS has ever offered the cluster version at all.
    name_a, name_b = _ADDONS
    versions_a, versions_b = cluster_versions_by_addon[name_a], cluster_versions_by_addon[name_b]
    only_a = sorted(set(versions_a) - set(versions_b))
    only_b = sorted(set(versions_b) - set(versions_a))
    assert only_a or only_b, (
        f"{name_a} and {name_b} name identical cluster-version sets: {versions_a!r}"
    )
    mismatched_name, mismatched_version = (name_b, only_a[0]) if only_a else (name_a, only_b[0])
    cross = eks.describe_addon_versions(addonName=mismatched_name, kubernetesVersion=mismatched_version)
    assert cross.get("addons") == [], (
        f"{mismatched_name} filtered to {mismatched_version} (named only by the other add-on, "
        f"not a version EKS has withdrawn) must be empty; got {cross.get('addons')!r}"
    )

    # AND, not OR: an addonName filter matching nothing is not rescued by a kubernetesVersion
    # filter that matches a real, currently-offered cluster version.
    unknown = eks.describe_addon_versions(
        addonName="sim2real-no-such-addon", kubernetesVersion=versions_a[len(versions_a) // 2]
    )
    assert unknown.get("addons") == [], (
        f"an unknown add-on name combined with a real kubernetesVersion must still give an empty "
        f"list; got {unknown.get('addons')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
