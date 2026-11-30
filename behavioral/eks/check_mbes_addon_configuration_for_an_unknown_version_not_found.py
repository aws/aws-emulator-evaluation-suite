"""mbes-addon-configuration-for-an-unknown-version-not-found."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mbes-addon-configuration-for-an-unknown-version-not-found"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDON = "cert-manager"
_OTHER_ADDON = "amazon-sagemaker-hyperpod-training-operator"
_GHOST_VERSION = "v0.0.0-eksbuild.1"


def _not_found(eks, addon_name: str, addon_version: str) -> tuple[str, str]:
    """(code, message) DescribeAddonConfiguration raises for addon_name/addon_version."""
    try:
        eks.describe_addon_configuration(addonName=addon_name, addonVersion=addon_version)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"{addon_name}@{addon_version} unexpectedly resolved a schema")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAddonConfiguration keys on the (name, version) pair, not on either alone: a listed
    cert-manager version resolves, a never-published version is rejected, and so is the operator
    add-on's own real version when paired with cert-manager's name — all three checked against the exact catalog message.
    """
    eks = ctx.client("eks")
    listed = [v["addonVersion"] for v in eks.describe_addon_versions(addonName=_ADDON)["addons"][0]["addonVersions"]]
    assert _GHOST_VERSION not in listed, f"{_GHOST_VERSION} must not be a catalog version"

    ok = eks.describe_addon_configuration(addonName=_ADDON, addonVersion=listed[0])
    assert ok.get("configurationSchema"), "positive control: a listed version must return its schema"

    code, message = _not_found(eks, _ADDON, _GHOST_VERSION)
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Schema not found for requested addonName=[{_ADDON}] and addonVersion=[{_GHOST_VERSION}]",
    ), (code, message)

    other_versions = [
        v["addonVersion"] for v in eks.describe_addon_versions(addonName=_OTHER_ADDON)["addons"][0]["addonVersions"]
    ]
    foreign = next((v for v in other_versions if v not in set(listed)), None)
    assert foreign is not None, (
        f"every {_OTHER_ADDON} version is also a {_ADDON} version; no foreign version to pair with"
    )

    foreign_ok = eks.describe_addon_configuration(addonName=_OTHER_ADDON, addonVersion=foreign)
    assert foreign_ok.get("configurationSchema"), (
        f"{_OTHER_ADDON}@{foreign} must itself resolve a schema; it is swapped onto {_ADDON} below"
    )

    code, message = _not_found(eks, _ADDON, foreign)
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Schema not found for requested addonName=[{_ADDON}] and addonVersion=[{foreign}]",
    ), (code, message)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
