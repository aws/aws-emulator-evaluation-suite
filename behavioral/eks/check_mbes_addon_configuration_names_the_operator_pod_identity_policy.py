"""mbes-addon-configuration-names-the-operator-pod-identity-policy."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "mbes-addon-configuration-names-the-operator-pod-identity-policy"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_OPERATOR = "amazon-sagemaker-hyperpod-training-operator"
_CERT_MANAGER = "cert-manager"
_POLICY = "arn:aws:iam::aws:policy/AmazonSageMakerHyperPodTrainingOperatorAccess"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAddonConfiguration: the operator recommends a Pod Identity policy, cert-manager none.

    The newest operator version's podIdentityConfiguration must name a service account recommending
    AmazonSageMakerHyperPodTrainingOperatorAccess, consistent with requiresIamPermissions; cert-manager's must be empty.
    """
    eks = ctx.client("eks")
    got = {}
    for name in (_OPERATOR, _CERT_MANAGER):
        entry = eks.describe_addon_versions(addonName=name)["addons"][0]
        newest = entry["addonVersions"][0]
        resp = eks.describe_addon_configuration(addonName=name, addonVersion=newest["addonVersion"])
        assert (resp.get("addonName"), resp.get("addonVersion")) == (name, newest["addonVersion"]), (
            f"the configuration must echo {name}@{newest['addonVersion']}; got "
            f"{resp.get('addonName')!r}@{resp.get('addonVersion')!r}"
        )
        schema = json.loads(resp["configurationSchema"])
        assert schema.get("$schema") == "http://json-schema.org/draft-07/schema#", (
            f"{name}'s configurationSchema must be draft-07 JSON Schema; got {schema.get('$schema')!r}"
        )
        got[name] = (newest.get("requiresIamPermissions"), resp.get("podIdentityConfiguration"))

    needs_iam, pod_identity = got[_OPERATOR]
    assert needs_iam is True, "the operator's newest version must require IAM permissions"
    assert isinstance(pod_identity, list) and len(pod_identity) == 1, (
        f"the operator must describe exactly one Pod Identity association; got {pod_identity!r}"
    )
    assert pod_identity[0].get("serviceAccount"), f"the association must name a service account; got {pod_identity!r}"
    assert _POLICY in (pod_identity[0].get("recommendedManagedPolicies") or []), (
        f"the association must recommend {_POLICY}; got {pod_identity[0].get('recommendedManagedPolicies')!r}"
    )

    needs_iam, pod_identity = got[_CERT_MANAGER]
    assert needs_iam is False, "cert-manager's newest version must not require IAM permissions"
    assert pod_identity == [], f"cert-manager must report an EMPTY podIdentityConfiguration; got {pod_identity!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
