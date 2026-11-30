"""create-addon-on-missing-cluster-rejected-before-schema-validation."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "create-addon-on-missing-cluster-rejected-before-schema-validation"
GROUP = "addon-validation-ordering"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateAddon on a missing cluster is ResourceNotFoundException for valid and schema-invalid
    configuration alike: the cluster is resolved before the document is validated.
    The refused installs leave no cluster or add-on behind."""
    eks = ctx.client("eks")
    cluster = ctx.unique_name("sim2real-scn-efsfips-none-")

    # Positive control: the document is valid for the current schema, so a refusal below is about
    # the cluster and not the payload.
    k8s = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"][0]["clusterVersion"]
    listed = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s)["addons"]
    assert len(listed) == 1 and listed[0]["addonVersions"], f"catalog lookup returned {listed!r}"
    schema = json.loads(eks.describe_addon_configuration(
        addonName=_ADDON, addonVersion=listed[0]["addonVersions"][0]["addonVersion"],
    )["configurationSchema"])
    assert (schema.get("properties") or {}).get("useFIPS", {}).get("type") == "boolean", (
        f"useFIPS is not a boolean property of the schema: {schema.get('properties')!r}"
    )

    missing = f"No cluster found for name: {cluster}."
    valid, valid_message = _error(lambda: eks.create_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues='{"useFIPS": true}',
        resolveConflicts="OVERWRITE"))
    assert valid == "ResourceNotFoundException", (
        f"a valid install on missing cluster {cluster} gave {valid!r}"
    )
    assert valid_message == missing, f"expected message {missing!r}, got {valid_message!r}"

    invalid, invalid_message = _error(lambda: eks.create_addon(
        clusterName=cluster, addonName=_ADDON, configurationValues='{"useFIPS": "true"}'))
    assert invalid == "ResourceNotFoundException", (
        f"a schema-invalid install on missing cluster {cluster} gave {invalid!r}; the cluster "
        f"lookup must precede configuration validation"
    )
    assert invalid_message == missing, (
        f"the schema-invalid install must be refused for the cluster, not the document: expected "
        f"{missing!r}, got {invalid_message!r}"
    )

    listing, listing_message = _error(lambda: eks.list_addons(clusterName=cluster))
    assert listing == "ResourceNotFoundException", (
        f"list_addons on {cluster} after two refused installs gave {listing!r}"
    )
    assert listing_message == missing, f"expected message {missing!r}, got {listing_message!r}"
    described, described_message = _error(lambda: eks.describe_cluster(name=cluster))
    assert described == "ResourceNotFoundException", (
        f"describe_cluster({cluster}) after two refused installs gave {described!r}"
    )
    assert described_message == missing, f"expected message {missing!r}, got {described_message!r}"


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
