"""efs-csi-driver-configuration-lookup-with-another-addons-version-not-found."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "efs-csi-driver-configuration-lookup-with-another-addons-version-not-found"
GROUP = "addon-configuration"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"
_OTHER = "vpc-cni"


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A configuration-schema lookup pairing the EFS CSI driver with a version only vpc-cni publishes is not found.

    The schema is keyed on the (add-on, version) pair, so a caller checking `useFIPS` never gets
    another add-on's schema for a version string that exists elsewhere in the catalog.
    """
    eks = ctx.client("eks")
    efs_versions = _versions(eks, _ADDON)
    other_versions = _versions(eks, _OTHER)
    foreign = next((v for v in other_versions if v not in set(efs_versions)), None)
    assert foreign is not None, (
        f"every {_OTHER} version is also an {_ADDON} version; no foreign version to pair with"
    )
    own = efs_versions[0]
    assert own not in set(other_versions), (
        f"{_ADDON}'s newest version {own!r} is also listed for {_OTHER}; the swap would be ambiguous"
    )

    # Positive controls: each version resolves under the add-on that publishes it.
    efs = eks.describe_addon_configuration(addonName=_ADDON, addonVersion=own)
    assert (efs.get("addonName"), efs.get("addonVersion")) == (_ADDON, own), (
        f"the {_ADDON} lookup answered for {efs.get('addonName')!r} {efs.get('addonVersion')!r}"
    )
    efs_schema = json.loads(efs["configurationSchema"])
    props = efs_schema.get("properties") or {}
    assert (props.get("useFIPS") or {}).get("type") == "boolean", (
        f"{_ADDON} {own} must declare useFIPS as a boolean; its properties are {sorted(props)!r}"
    )
    other = eks.describe_addon_configuration(addonName=_OTHER, addonVersion=foreign)
    assert (other.get("addonName"), other.get("addonVersion")) == (_OTHER, foreign), (
        f"the {_OTHER} lookup answered for {other.get('addonName')!r} {other.get('addonVersion')!r}"
    )
    assert json.loads(other["configurationSchema"]) != efs_schema, (
        f"{_OTHER} {foreign} and {_ADDON} {own} returned the same schema"
    )

    # The swapped pairs: each version under the add-on that does not publish it.
    got = _error(lambda: eks.describe_addon_configuration(addonName=_ADDON, addonVersion=foreign))
    assert got == ("ResourceNotFoundException",
                   f"Schema not found for requested addonName=[{_ADDON}] and addonVersion=[{foreign}]"), (
        f"{_ADDON} with {_OTHER}'s version {foreign!r} returned {got!r}"
    )
    got = _error(lambda: eks.describe_addon_configuration(addonName=_OTHER, addonVersion=own))
    assert got == ("ResourceNotFoundException",
                   f"Schema not found for requested addonName=[{_OTHER}] and addonVersion=[{own}]"), (
        f"{_OTHER} with {_ADDON}'s version {own!r} returned {got!r}"
    )


def _versions(eks, addon: str) -> list[str]:
    """The add-on's version strings in catalog order, following nextToken."""
    kwargs: dict = {"addonName": addon}
    addons: list[dict] = []
    while True:
        resp = eks.describe_addon_versions(**kwargs)
        addons.extend(resp.get("addons") or [])
        if not resp.get("nextToken"):
            break
        kwargs["nextToken"] = resp["nextToken"]
    assert [a["addonName"] for a in addons] == [addon], (
        f"lookup of {addon!r} returned add-ons {[a['addonName'] for a in addons]!r}"
    )
    names = [v["addonVersion"] for v in addons[0]["addonVersions"]]
    assert names, f"{addon!r} lists no versions"
    return names


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("the lookup SUCCEEDED; real AWS refuses it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
