"""configuration-profile-survives-delete-attempt-via-unrelated-application."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-profile-survives-delete-attempt-via-unrelated-application"
GROUP = "overly-permissive"
SERVICES = ["appconfig"]


def _error(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails,
    naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _ignore_already_deleted(fn):
    """Run fn(); the check's own positive control already deletes this resource, so a
    ResourceNotFoundException here means teardown has nothing left to do."""
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteConfigurationProfile naming a sibling application is rejected, and the profile, its
    listing and its stored hosted configuration version all survive; the owning application can
    then delete the version and the profile."""
    ac = ctx.client("appconfig")
    owning_app = ac.create_application(Name=ctx.unique_name("sim2real-behav-app-"))["Id"]
    ctx.on_cleanup(lambda: ac.delete_application(ApplicationId=owning_app))
    sibling_app = ac.create_application(Name=ctx.unique_name("sim2real-behav-app-"))["Id"]
    ctx.on_cleanup(lambda: ac.delete_application(ApplicationId=sibling_app))

    profile_name = ctx.unique_name("sim2real-behav-cp-")
    profile_id = ac.create_configuration_profile(
        ApplicationId=owning_app, Name=profile_name, LocationUri="hosted"
    )["Id"]
    ctx.on_cleanup(
        lambda: _ignore_already_deleted(
            lambda: ac.delete_configuration_profile(
                ApplicationId=owning_app, ConfigurationProfileId=profile_id
            )
        )
    )

    stored_content = b'{"limit": 42}'
    version_number = ac.create_hosted_configuration_version(
        ApplicationId=owning_app,
        ConfigurationProfileId=profile_id,
        ContentType="application/json",
        Content=stored_content,
    )["VersionNumber"]
    ctx.on_cleanup(
        lambda: _ignore_already_deleted(
            lambda: ac.delete_hosted_configuration_version(
                ApplicationId=owning_app,
                ConfigurationProfileId=profile_id,
                VersionNumber=version_number,
            )
        )
    )

    code, message = _error(
        lambda: ac.delete_configuration_profile(
            ApplicationId=sibling_app, ConfigurationProfileId=profile_id
        )
    )
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code}"
    expected_message = (
        f"Configuration Profile with Application Id {sibling_app} and Configuration Profile Id "
        f"{profile_id} could not be found for account {ctx.account}."
    )
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    surviving = ac.get_configuration_profile(
        ApplicationId=owning_app, ConfigurationProfileId=profile_id
    )
    assert surviving["Id"] == profile_id, f"expected profile {profile_id} intact, got {surviving!r}"
    assert surviving["Name"] == profile_name, (
        f"expected name {profile_name!r} intact, got {surviving['Name']!r}"
    )

    listed_ids = set()
    for page in ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=owning_app):
        listed_ids.update(item["Id"] for item in page["Items"])
    assert profile_id in listed_ids, (
        f"expected {profile_id} still in the owning application's listing, got {sorted(listed_ids)!r}"
    )

    surviving_version = ac.get_hosted_configuration_version(
        ApplicationId=owning_app, ConfigurationProfileId=profile_id, VersionNumber=version_number
    )
    surviving_content = surviving_version["Content"].read()
    assert surviving_content == stored_content, (
        f"expected stored content {stored_content!r} intact, got {surviving_content!r}"
    )
    assert surviving_version["ContentType"] == "application/json", (
        f"expected ContentType 'application/json' intact, got {surviving_version['ContentType']!r}"
    )

    # Positive control: the owning application can still delete the version, then the profile,
    # proving the rejection above is about the application boundary, not a frozen target.
    ac.delete_hosted_configuration_version(
        ApplicationId=owning_app, ConfigurationProfileId=profile_id, VersionNumber=version_number
    )
    version_gone = _error(
        lambda: ac.get_hosted_configuration_version(
            ApplicationId=owning_app,
            ConfigurationProfileId=profile_id,
            VersionNumber=version_number,
        )
    )
    expected_version_gone = (
        "ResourceNotFoundException",
        f"Hosted Configuration Version with Application Id {owning_app}, Configuration Profile Id "
        f"{profile_id}, and Version {version_number} could not be found for account {ctx.account}",
    )
    assert version_gone == expected_version_gone, (
        f"expected {expected_version_gone!r} after owner delete, got {version_gone!r}"
    )

    ac.delete_configuration_profile(ApplicationId=owning_app, ConfigurationProfileId=profile_id)
    profile_gone = _error(
        lambda: ac.get_configuration_profile(
            ApplicationId=owning_app, ConfigurationProfileId=profile_id
        )
    )
    expected_profile_gone = (
        "ResourceNotFoundException",
        f"Configuration Profile with Application Id {owning_app} and Configuration Profile Id "
        f"{profile_id} could not be found for account {ctx.account}.",
    )
    assert profile_gone == expected_profile_gone, (
        f"expected {expected_profile_gone!r} after owner delete, got {profile_gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
