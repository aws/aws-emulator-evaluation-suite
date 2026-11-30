"""configuration-profile-identifier-not-found-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-profile-identifier-not-found-rejected"
GROUP = "reference-boundary"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-profile-not-found"}


def _error(fn):
    """The botocore (Error.Code, Error.Message) fn() raises.

    Raises on unexpected SUCCESS rather than returning a falsy sentinel: an emulator that accepts
    input real AWS refuses is the strongest signal available.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(
        f"the call under test SUCCEEDED where real AWS refuses it — this is an "
        f"over-permissiveness failure, not an error-code mismatch: got {result!r}"
    )


_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _items(pages):
    """Flatten an AppConfig paginator's pages.

    Spelled as `get_paginator(...)` at each call site on purpose: tools/build_manifest reads the
    operation name out of that string constant, so a bound method would drop the List ops.
    """
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    AppConfig refuses to delete an application that still has environments, refuses to delete a
    configuration profile that still has hosted versions, and puts a deletion-protection window on
    environments and profiles a recent request touched, hence `DeletionProtectionCheck="BYPASS"`.
    """
    try:
        environments = _items(ac.get_paginator("list_environments").paginate(
            ApplicationId=app_id))
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return
        raise
    for env in environments:
        deadline = time.monotonic() + timeout_s
        for dep in _items(ac.get_paginator("list_deployments").paginate(
                ApplicationId=app_id, EnvironmentId=env["Id"])):
            if dep.get("State") in _TERMINAL_DEPLOYMENT:
                continue
            try:
                ac.stop_deployment(ApplicationId=app_id, EnvironmentId=env["Id"],
                                   DeploymentNumber=dep["DeploymentNumber"])
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") not in (
                        "BadRequestException", "ResourceNotFoundException"):
                    raise
        state = None
        while time.monotonic() < deadline:
            state = ac.get_environment(ApplicationId=app_id,
                                       EnvironmentId=env["Id"]).get("State")
            if state not in ("Deploying", "RollingBack"):
                break
            time.sleep(2.0)
    for profile in _items(ac.get_paginator("list_configuration_profiles").paginate(
            ApplicationId=app_id)):
        for version in _items(ac.get_paginator("list_hosted_configuration_versions").paginate(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"])):
            ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=profile["Id"],
                VersionNumber=version["VersionNumber"])
        ac.delete_configuration_profile(ApplicationId=app_id,
                                        ConfigurationProfileId=profile["Id"],
                                        DeletionProtectionCheck="BYPASS")
    for env in _items(ac.get_paginator("list_environments").paginate(ApplicationId=app_id)):
        ac.delete_environment(ApplicationId=app_id, EnvironmentId=env["Id"],
                              DeletionProtectionCheck="BYPASS")
    ac.delete_application(ApplicationId=app_id)


def _new_application(ctx, ac):
    """One application, with its whole-subtree teardown registered before anything is put in it."""
    name = ctx.unique_name("sim2real-scn-app-")
    app_id = ac.create_application(Name=name, Description="sim2real reference-boundary check",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


@tags('axis:rejection', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """GetConfigurationProfile refuses a profile id that was never created under a real
    application, and refuses a real profile id read through a nonexistent application id, both
    with the exact ResourceNotFoundException message; neither call creates or lists anything.
    """
    ac = ctx.client("appconfig")

    name_a, app_a = _new_application(ctx, ac)
    name_cp = ctx.unique_name("sim2real-scn-cp-")
    cp_a = ac.create_configuration_profile(ApplicationId=app_a, Name=name_cp,
                                           LocationUri="hosted", Type="AWS.Freeform",
                                           Tags=_TAGS)["Id"]

    # POSITIVE CONTROL: the profile resolves under its own, real application.
    assert ac.get_configuration_profile(ApplicationId=app_a,
                                        ConfigurationProfileId=cp_a)["Name"] == name_cp, (
        f"profile {cp_a!r} must resolve under its own application {app_a!r}"
    )

    # A profile id that was never created, under a REAL application.
    bogus_cp = ctx.unique_name("sim2real-scn-cp-absent-")
    code, message = _error(lambda: ac.get_configuration_profile(
        ApplicationId=app_a, ConfigurationProfileId=bogus_cp))
    assert code == "ResourceNotFoundException", (
        f"a profile id that was never created must be refused ResourceNotFoundException under a "
        f"real application, got {code!r}"
    )
    expected_cp_missing = (
        f"Configuration Profile with Application Id {app_a} and Configuration Profile Id "
        f"{bogus_cp} could not be found for account {ctx.account}."
    )
    assert message == expected_cp_missing, (
        f"a never-created profile id under a real application reads {message!r}, expected "
        f"{expected_cp_missing!r}"
    )

    # THE neighbouring claim: a REAL profile id, read through an application id that itself does
    # not exist, is refused the same composite not-found — the broken member moving from the
    # profile to the application must not change which lookup is reported missing.
    bogus_app = ctx.unique_name("sim2real-scn-app-absent-")
    code, message = _error(lambda: ac.get_configuration_profile(
        ApplicationId=bogus_app, ConfigurationProfileId=cp_a))
    assert code == "ResourceNotFoundException", (
        f"a real profile id read through a nonexistent application must be refused "
        f"ResourceNotFoundException, got {code!r}"
    )
    expected_app_missing = (
        f"Configuration Profile with Application Id {bogus_app} and Configuration Profile Id "
        f"{cp_a} could not be found for account {ctx.account}."
    )
    assert message == expected_app_missing, (
        f"a real profile read through a nonexistent application reads {message!r}, expected "
        f"{expected_app_missing!r}"
    )

    # EFFECT ABSENT: neither refusal created or exposed anything.
    cp_ids = [p["Id"] for p in _items(ac.get_paginator("list_configuration_profiles").paginate(
        ApplicationId=app_a))]
    assert cp_ids == [cp_a], (
        f"application {app_a!r} must hold exactly its own profile, got {cp_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
