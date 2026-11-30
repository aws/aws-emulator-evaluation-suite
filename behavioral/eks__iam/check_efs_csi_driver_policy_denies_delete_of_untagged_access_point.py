"""efs-csi-driver-policy-denies-delete-of-untagged-access-point."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "efs-csi-driver-policy-denies-delete-of-untagged-access-point"
GROUP = "addon-pod-identity"
SERVICES = ["eks", "iam"]

_ADDON = "aws-efs-csi-driver"
_CONTROLLER_SA = "efs-csi-controller-sa"
_POLICY_NAME = "AmazonEFSCSIDriverPolicy"
_TAG = "efs.csi.aws.com/cluster"


@tags("axis:happy-path", "plane:control", "cap:c7")
def run(ctx) -> None:
    """IAM evaluates the recommended EFS CSI driver policy to allow DeleteAccessPoint only on a
    resource carrying the driver's tag (not an untagged one, nor a tag on the request), and to deny
    DeleteFileSystem, which no statement grants."""
    document = _driver_policy_document(ctx)
    act = "elasticfilesystem:DeleteAccessPoint"

    allowed = _decide(ctx, document, act, {f"aws:ResourceTag/{_TAG}": "true"})
    assert allowed == "allowed", f"{act} on a resource tagged {_TAG} evaluated {allowed!r}"

    untagged = _decide(ctx, document, act, {})
    assert untagged == "implicitDeny", f"{act} on an untagged resource evaluated {untagged!r}"

    wrong_key = _decide(ctx, document, act, {f"aws:RequestTag/{_TAG}": "true"})
    assert wrong_key == "implicitDeny", (
        f"{act} with the tag on the REQUEST, not the resource, evaluated {wrong_key!r}"
    )

    fs = _decide(ctx, document, "elasticfilesystem:DeleteFileSystem",
                 {f"aws:ResourceTag/{_TAG}": "true"})
    assert fs == "implicitDeny", f"DeleteFileSystem evaluated {fs!r}; no statement grants it"


def _recommended_policies(eks) -> dict[str, list[str]]:
    """serviceAccount -> recommended managed policy ARNs for EKS's default driver version."""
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

def _driver_policy_document(ctx) -> str:
    """The default version of the EKS-recommended EFS driver policy, read from IAM by the ARN EKS
    names — not a copy pinned here, so the check follows the policy as AWS revises it."""
    recs = _recommended_policies(ctx.client("eks"))
    arns = [a for a in recs.get(_CONTROLLER_SA, []) if a.endswith("/" + _POLICY_NAME)]
    assert len(arns) == 1, (
        f"{_CONTROLLER_SA} recommends {recs.get(_CONTROLLER_SA)!r}; expected one {_POLICY_NAME}"
    )
    iam = ctx.client("iam")
    pol = iam.get_policy(PolicyArn=arns[0])["Policy"]
    doc = iam.get_policy_version(PolicyArn=arns[0], VersionId=pol["DefaultVersionId"])
    document = doc["PolicyVersion"]["Document"]
    return document if isinstance(document, str) else json.dumps(document)


def _decide(ctx, document: str, action: str, context: dict) -> str:
    """IAM's evaluation of one action against the document under the given context keys."""
    entries = [
        {"ContextKeyName": k, "ContextKeyValues": v if isinstance(v, list) else [v],
         "ContextKeyType": "stringList" if isinstance(v, list) else "string"}
        for k, v in context.items()
    ]
    resp = ctx.client("iam").simulate_custom_policy(
        PolicyInputList=[document], ActionNames=[action], ResourceArns=["*"],
        ContextEntries=entries)
    results = resp["EvaluationResults"]
    assert len(results) == 1, f"simulation of {action} returned {len(results)} results"
    return results[0]["EvalDecision"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

