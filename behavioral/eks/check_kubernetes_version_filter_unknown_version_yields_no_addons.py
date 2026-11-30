"""kubernetes-version-filter-unknown-version-yields-no-addons."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "kubernetes-version-filter-unknown-version-yields-no-addons"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c5")
def run(ctx) -> None:
    """A Kubernetes version EKS has never offered — well-formed but unsupported, or outright
    malformed — filters the add-on catalog to an empty list with HTTP 200, never a validation
    error or the unfiltered catalog, the same way a supported version's non-empty result controls.
    """
    eks = ctx.client("eks")
    k8s = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"][0]["clusterVersion"]

    control = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s)["addons"]
    assert [a["addonName"] for a in control] == [_ADDON], (
        f"control lookup on {k8s} returned {[a['addonName'] for a in control]!r}"
    )
    assert control[0].get("addonVersions"), f"{_ADDON} has no versions on {k8s}"

    offered = {v["clusterVersion"] for v in
               eks.describe_cluster_versions(includeAll=True)["clusterVersions"]}
    for bad in ("9.99", "not-a-version"):
        assert bad not in offered, f"{bad!r} is unexpectedly an offered cluster version"
        resp = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=bad)
        assert resp.get("addons") == [], (
            f"kubernetesVersion={bad!r} returned {resp.get('addons')!r}, expected an empty list"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
