"""efs-csi-driver-catalog-entry-is-aws-owned-storage-addon."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "efs-csi-driver-catalog-entry-is-aws-owned-storage-addon"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c5")
def run(ctx) -> None:
    """The EFS CSI driver's catalog entry is an AWS-owned storage add-on in kube-system, and the
    server-side `types` filter honours it: storage returns it, networking does not."""
    eks = ctx.client("eks")
    k8s = _default_cluster_version(eks)

    entry = _addons(eks, addonName=_ADDON)
    assert [a["addonName"] for a in entry] == [_ADDON], (
        f"by-name lookup returned {[a['addonName'] for a in entry]!r}, expected exactly [{_ADDON!r}]"
    )
    meta = {k: entry[0].get(k) for k in ("type", "publisher", "owner", "defaultNamespace")}
    assert meta == {"type": "storage", "publisher": "eks", "owner": "aws",
                    "defaultNamespace": "kube-system"}, (
        f"{_ADDON} catalog metadata is {meta!r}"
    )

    storage = {a["addonName"]: a["type"] for a in _addons(eks, kubernetesVersion=k8s,
                                                            types=["storage"])}
    assert _ADDON in storage, (
        f"types=['storage'] on {k8s} omitted {_ADDON}; it returned {sorted(storage)!r}"
    )
    assert set(storage.values()) == {"storage"}, (
        f"types=['storage'] returned add-ons of other types: {storage!r}"
    )

    networking = {a["addonName"]: a["type"] for a in _addons(eks, kubernetesVersion=k8s,
                                                               types=["networking"])}
    assert networking, f"types=['networking'] on {k8s} returned nothing — the filter control failed"
    assert _ADDON not in networking, (
        f"types=['networking'] returned the storage add-on {_ADDON}: {sorted(networking)!r}"
    )
    assert set(networking.values()) == {"networking"}, (
        f"types=['networking'] returned add-ons of other types: {networking!r}"
    )


def _default_cluster_version(eks) -> str:
    """The Kubernetes version EKS creates a cluster at when none is named."""
    versions = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"]
    assert len(versions) == 1, f"defaultOnly returned {len(versions)} versions: {versions!r}"
    return versions[0]["clusterVersion"]


def _addons(eks, **kwargs) -> list[dict]:
    """Every add-on DescribeAddonVersions returns, following nextToken."""
    out: list[dict] = []
    while True:
        resp = eks.describe_addon_versions(**kwargs)
        out.extend(resp.get("addons") or [])
        token = resp.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
