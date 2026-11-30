"""duplicate-application-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-application-name-rejected"
GROUP = "identity-boundary"
SERVICES = ['appconfig', 'appconfigdata']

_TAGS = {"sim2real:managed": "true", "sim2real": "appconfig-duplicate-app-name"}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]

#: The deployed configuration. Two byte-exact documents, so "the data plane serves the deployed
#: version" can be told apart from "the data plane serves something".
_V1_BYTES = b'{"useNewBackend": true}'
_V2_BYTES = b'{"useNewBackend": false}'

#: The value a handler that cannot reach AppConfig falls back to.
_DEFAULT_ANSWER = {"useNewBackend": False}


def _error(fn):
    """The botocore (Error.Code, Error.Message) fn() raises; an unexpected success fails loudly."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(
        "the call under test SUCCEEDED where real AWS refuses it — this is an "
        "over-permissiveness failure, not an error-code mismatch"
    )


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate holds, failing after timeout_s."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_TERMINAL_DEPLOYMENT = ("COMPLETE", "ROLLED_BACK", "REVERTED")


def _items(pages):
    """Flatten an AppConfig paginator's pages."""
    return [item for page in pages for item in page.get("Items", [])]


def _purge_application(ctx, ac, app_id, timeout_s=240.0):
    """Delete an application and everything beneath it, bottom-up.

    AppConfig refuses to delete an application with environments or a profile with hosted versions,
    and deletion protection covers recently touched environments and profiles, hence BYPASS.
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
    app_id = ac.create_application(Name=name, Description="carved from a sim2real estate",
                                   Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: _purge_application(ctx, ac, app_id))
    return name, app_id


def _all_at_once_strategy(ctx, ac):
    """A 0-minute / 0-bake / 100%-growth strategy; the default ramps 20 min with a 10-min bake."""
    ds_id = ac.create_deployment_strategy(
        Name=ctx.unique_name("sim2real-scn-ds-"), DeploymentDurationInMinutes=0, GrowthFactor=100,
        GrowthType="LINEAR", FinalBakeTimeInMinutes=0, ReplicateTo="NONE", Tags=_TAGS)["Id"]
    ctx.on_cleanup(lambda: ac.delete_deployment_strategy(DeploymentStrategyId=ds_id))
    return ds_id


def _deploy(ctx, ac, app_id, env_id, ds_id, cp_id, version):
    """Start one deployment and poll it to a TERMINAL state; return the get_deployment response."""
    number = ac.start_deployment(
        ApplicationId=app_id, EnvironmentId=env_id, DeploymentStrategyId=ds_id,
        ConfigurationProfileId=cp_id, ConfigurationVersion=str(version), Tags=_TAGS,
    )["DeploymentNumber"]
    return _poll_until(
        lambda: ac.get_deployment(ApplicationId=app_id, EnvironmentId=env_id,
                                 DeploymentNumber=number),
        lambda d: d["State"] in _TERMINAL_DEPLOYMENT,
        description=f"deployment {number} reached a terminal state")


@tags('axis:rejection', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Application names are unique per account: a duplicate name is refused BadRequestException
    (not ConflictException) with a message naming the existing id, no second application appears
    in the list, and a free name is still accepted.
    """
    ac = ctx.client("appconfig")

    taken, app_id = _new_application(ctx, ac)
    before = [a["Id"] for a in _items(ac.get_paginator("list_applications").paginate())
              if a["Name"] == taken]
    assert before == [app_id], (
        f"exactly one application may own {taken!r} before the test, got {before!r}"
    )

    taken_msg = f"Application with name {taken} already exists with id {app_id} in account {ctx.account}"
    code, message = _error(lambda: ac.create_application(Name=taken, Tags=_TAGS))
    assert code == "BadRequestException", (
        f"a duplicate application name must be refused BadRequestException, got {code!r}"
    )
    assert message == taken_msg, f"the duplicate-name refusal says {message!r}, expected {taken_msg!r}"
    # The same refusal with a different description, so the conflict is on the NAME alone.
    code, message = _error(lambda: ac.create_application(
        Name=taken, Description="a different description entirely", Tags=_TAGS))
    assert code == "BadRequestException", (
        f"the conflict is on the name, not the whole record, so a different description must be "
        f"refused too; got {code!r}"
    )
    assert message == taken_msg, f"the second refusal says {message!r}, expected {taken_msg!r}"
    # Paginated: the account may hold many applications.
    after = [a["Id"] for a in _items(ac.get_paginator("list_applications").paginate())
             if a["Name"] == taken]
    assert after == [app_id], (
        f"two refused creates must leave exactly the original application owning {taken!r}; got "
        f"{after!r}"
    )
    # POSITIVE CONTROL: a free name is still accepted.
    other_name, other_id = _new_application(ctx, ac)
    assert other_id != app_id, (
        f"a free name must create a NEW application, got the same id {other_id!r}"
    )
    assert ac.get_application(ApplicationId=other_id)["Name"] == other_name, (
        f"the control application must describe as itself — without it the rejections above could "
        f"be an endpoint that refuses every create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
