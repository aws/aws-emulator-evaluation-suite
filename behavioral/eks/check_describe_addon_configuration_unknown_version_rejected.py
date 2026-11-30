"""describe-addon-configuration-unknown-version-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-addon-configuration-unknown-version-rejected"
GROUP = "addon-configuration"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c5")
def run(ctx) -> None:
    """DescribeAddonConfiguration matches on the exact, fully-qualified version string.

    The listed version resolves (positive control); the same version with its build suffix dropped, or one never published, must both miss.
    """
    eks = ctx.client("eks")
    k8s = eks.describe_cluster_versions(defaultOnly=True)["clusterVersions"][0]["clusterVersion"]
    versions = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s)["addons"]
    assert len(versions) == 1, f"lookup of {_ADDON} returned {len(versions)} add-ons"
    listed = [v["addonVersion"] for v in versions[0]["addonVersions"]]
    assert listed, f"{_ADDON} lists no versions for {k8s}"
    good = listed[0]

    # Positive control: the listed version resolves to a schema.
    schema = eks.describe_addon_configuration(addonName=_ADDON, addonVersion=good)
    assert schema.get("configurationSchema"), f"{good} returned no configurationSchema: {schema!r}"

    truncated = good.split("-eksbuild")[0]
    assert truncated != good, f"{good!r} carries no -eksbuild suffix to drop"
    got = _error(lambda: eks.describe_addon_configuration(addonName=_ADDON, addonVersion=truncated))
    assert got == ("ResourceNotFoundException",
                    f"Schema not found for requested addonName=[{_ADDON}] and addonVersion=[{truncated}]"), (
        f"version {truncated!r} (the listed {good!r} without its build suffix) gave {got!r}"
    )

    never = "v0.0.0-eksbuild.1"
    assert never not in listed, f"{never} is unexpectedly published"
    got = _error(lambda: eks.describe_addon_configuration(addonName=_ADDON, addonVersion=never))
    assert got == ("ResourceNotFoundException",
                    f"Schema not found for requested addonName=[{_ADDON}] and addonVersion=[{never}]"), (
        f"unpublished version {never!r} gave {got!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
