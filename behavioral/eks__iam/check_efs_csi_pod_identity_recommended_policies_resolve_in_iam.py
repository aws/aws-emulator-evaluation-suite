"""efs-csi-pod-identity-recommended-policies-resolve-in-iam."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "efs-csi-pod-identity-recommended-policies-resolve-in-iam"
GROUP = "addon-pod-identity"
SERVICES = ["eks", "iam"]

_ADDON = "aws-efs-csi-driver"
_CONTROLLER_SA = "efs-csi-controller-sa"
_NODE_SA = "efs-csi-node-sa"
#: What the controller needs to dynamically provision a volume: an access point, and the mount
#: targets that place it.
_CONTROLLER_NEEDS = {
    "elasticfilesystem:CreateAccessPoint",
    "elasticfilesystem:DeleteAccessPoint",
    "elasticfilesystem:DescribeMountTargets",
}


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c5")
def run(ctx) -> None:
    """Every managed policy ARN EKS's add-on catalog recommends for the driver's service accounts
    must resolve in IAM as an attachable AWS-managed policy at the path the ARN names, and the
    controller's EFS policy must grant what the controller actually does.
    """
    recs = _recommended_policies(ctx.client("eks"))
    assert sorted(recs) == sorted([_CONTROLLER_SA, _NODE_SA]), (
        f"podIdentityConfiguration names service accounts {sorted(recs)!r}"
    )
    iam = ctx.client("iam")
    efs_policy = None
    for sa, arns in sorted(recs.items()):
        assert arns, f"{sa} has no recommended managed policies"
        for arn in arns:
            assert arn.startswith("arn:aws:iam::aws:policy/"), f"{sa} recommends non-AWS ARN {arn!r}"
            pol = iam.get_policy(PolicyArn=arn)["Policy"]
            assert pol["Arn"] == arn, f"get_policy({arn!r}) answered for {pol['Arn']!r}"
            assert pol["IsAttachable"] is True, f"{arn} is not attachable"
            want_path = arn.removeprefix("arn:aws:iam::aws:policy").rsplit("/", 1)[0] + "/"
            assert pol["Path"] == want_path, f"{arn} has path {pol['Path']!r}, expected {want_path!r}"
            if sa == _CONTROLLER_SA and arn.endswith("/AmazonEFSCSIDriverPolicy"):
                efs_policy = pol
    assert efs_policy is not None, (
        f"{_CONTROLLER_SA} is not recommended AmazonEFSCSIDriverPolicy: {recs[_CONTROLLER_SA]!r}"
    )

    doc = iam.get_policy_version(PolicyArn=efs_policy["Arn"],
                                 VersionId=efs_policy["DefaultVersionId"])["PolicyVersion"]
    assert doc["IsDefaultVersion"] is True, f"version {doc['VersionId']} is not the default"
    statements = doc["Document"]["Statement"]
    granted = set()
    for st in statements:
        assert st["Effect"] == "Allow", f"unexpected {st['Effect']} statement {st!r}"
        acts = st["Action"]
        granted |= {acts} if isinstance(acts, str) else set(acts)
    missing = _CONTROLLER_NEEDS - granted
    assert not missing, f"AmazonEFSCSIDriverPolicy does not grant {sorted(missing)!r}"


def _recommended_policies(eks) -> dict[str, list[str]]:
    """serviceAccount -> recommended managed policy ARNs, for the default driver version EKS would
    install on a cluster created today."""
    k8s = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"][0]["clusterVersion"]
    addons = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s)["addons"]
    assert len(addons) == 1, f"lookup of {_ADDON} on {k8s} returned {len(addons)} add-ons"
    defaults = [
        v["addonVersion"] for v in addons[0]["addonVersions"]
        for c in v.get("compatibilities") or []
        if c.get("clusterVersion") == k8s and c.get("defaultVersion") is True
    ]
    assert len(defaults) == 1, f"{_ADDON} has {len(defaults)} default versions on {k8s}"
    conf = eks.describe_addon_configuration(addonName=_ADDON, addonVersion=defaults[0])
    pods = conf.get("podIdentityConfiguration") or []
    return {p["serviceAccount"]: list(p.get("recommendedManagedPolicies") or []) for p in pods}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

