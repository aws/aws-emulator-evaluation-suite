"""list-configuration-profiles-item-agrees-with-get."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-profiles-item-agrees-with-get"
GROUP = "representation"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "list-get-profile"}
_ID = "[a-z0-9]{4,7}"
_SHARED = ("ApplicationId", "Id", "LocationUri", "Name", "Type")
_SCHEMA = {"type": "object", "properties": {"limit": {"type": "integer"}}}


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(ac, app_id: str, **filters) -> dict:
    """Every profile summary of the application, keyed by Id, across all pages."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id, **filters)
    return {item["Id"]: item for page in pages for item in page["Items"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListConfigurationProfiles item and GetConfigurationProfile agree on ApplicationId, Id,
    LocationUri, Name and Type for a freeform and a feature-flag profile; the FeatureFlags
    Type filter lists only the feature-flag profile.
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-lgp-app-"), Tags=_TAGS)["Id"]
    assert re.fullmatch(_ID, app_id), (
        f"CreateApplication returned application id {app_id!r}, not {_ID}")
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))

    created = {}
    specs = [
        ("AWS.Freeform", [{"Type": "JSON_SCHEMA", "Content": json.dumps(_SCHEMA)}]),
        ("AWS.AppConfig.FeatureFlags", []),
    ]
    for profile_type, validators in specs:
        name = ctx.unique_name("sim2real-lgp-cp-")
        profile = ac.create_configuration_profile(
            ApplicationId=app_id, Name=name, LocationUri="hosted", Type=profile_type,
            Validators=validators, Tags=_TAGS,
        )
        assert re.fullmatch(_ID, profile["Id"]), (
            f"CreateConfigurationProfile returned profile id {profile['Id']!r}, not {_ID}")
        ctx.on_cleanup(_teardown(
            lambda pid=profile["Id"]: ac.delete_configuration_profile(
                ApplicationId=app_id, ConfigurationProfileId=pid),
            "ResourceNotFoundException"))
        created[profile["Id"]] = {"ApplicationId": app_id, "Id": profile["Id"],
                                  "LocationUri": "hosted", "Name": name, "Type": profile_type}

    listed = _listed(ac, app_id)
    assert set(listed) == set(created), (
        f"ListConfigurationProfiles returned {len(listed)} profiles, {len(created)} were created")
    for profile_id, want in created.items():
        got = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=profile_id)
        got_view = {k: got.get(k) for k in _SHARED}
        item_view = {k: listed[profile_id].get(k) for k in _SHARED}
        assert got_view == want, f"GetConfigurationProfile returned {got_view!r}, created {want!r}"
        assert item_view == got_view, (
            f"the list item {item_view!r} differs from GetConfigurationProfile {got_view!r}")

    flags = _listed(ac, app_id, Type="AWS.AppConfig.FeatureFlags")
    flag_types = sorted(item["Type"] for item in flags.values())
    assert flag_types == ["AWS.AppConfig.FeatureFlags"], (
        f"a FeatureFlags Type filter listed profiles of types {flag_types!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
