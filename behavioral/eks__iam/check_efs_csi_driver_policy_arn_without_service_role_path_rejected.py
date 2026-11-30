"""efs-csi-driver-policy-arn-without-service-role-path-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "efs-csi-driver-policy-arn-without-service-role-path-rejected"
GROUP = "addon-pod-identity"
SERVICES = ["eks", "iam"]

_ADDON = "aws-efs-csi-driver"
_CONTROLLER_SA = "efs-csi-controller-sa"
_POLICY_NAME = "AmazonEFSCSIDriverPolicy"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c5")
def run(ctx) -> None:
    """The EFS driver policy resolves only at the path EKS names; the path-less ARN is NoSuchEntity.

    The recommended ARN (under service-role/) resolves; the same policy name at the root path does
    not, because path is part of a managed policy's ARN identity, not just its name.
    """
    recs = _recommended_policies(ctx.client("eks"))
    arns = [a for a in recs.get(_CONTROLLER_SA, []) if a.endswith("/" + _POLICY_NAME)]
    assert len(arns) == 1, f"{_CONTROLLER_SA} recommends {recs.get(_CONTROLLER_SA)!r}"
    good = arns[0]
    assert "/service-role/" in good, f"the recommended ARN {good!r} has no service-role/ path"

    iam = ctx.client("iam")
    pol = iam.get_policy(PolicyArn=good)["Policy"]
    assert pol["PolicyName"] == _POLICY_NAME, f"{good} resolved to {pol['PolicyName']!r}"

    bad = "arn:aws:iam::aws:policy/" + _POLICY_NAME
    code, message = _error(lambda: iam.get_policy(PolicyArn=bad))
    assert code == "NoSuchEntity", f"get_policy({bad!r}) gave code {code!r}"
    assert message == f"Policy {bad} was not found.", f"get_policy({bad!r}) gave message {message!r}"


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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

