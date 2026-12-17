"""ssm-parameter-location-without-a-retrieval-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-parameter-location-without-a-retrieval-role-rejected"
GROUP = "configuration-source"
SERVICES = ["appconfig"]

_LABELS = {"sim2real": "parameter-source-role-required"}
_PROFILE_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn):
    """The (code, message) ``fn`` is refused with; an accepted call raises instead."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but profile {made.get('Id')!r} was created")


def _parameter_reader(ctx, iam, parameter_arn_of):
    """A role AppConfig can assume whose only grant is GetParameter on the profile's parameter."""
    role_name = ctx.unique_name("sim2real-ssmrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "appconfig.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABELS["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole answered an ARN that is not this account's role of the name sent"
    )
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "ssm:GetParameter",
                "Resource": parameter_arn_of(role_arn.split(":")[1]),
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="get-one-parameter", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="get-one-parameter"),
            "NoSuchEntity",
        )
    )
    return role_arn


def _profile_once_assumable(ac, ctx, **request):
    """Create the profile, waiting a bounded while for a fresh role to become assumable."""
    wait = 2.0
    for attempt in range(8):
        try:
            return ac.create_configuration_profile(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            fresh_role = err["Code"] == "BadRequestException" and "assume" in (err.get("Message") or "").lower()
            if not fresh_role or attempt == 7 or (ctx.time_left() or 900.0) < wait + 10:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    raise AssertionError("no answer after the bounded retries")


def _remove_application(ac, app_id):
    """Delete every profile still under the application, then the application."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    for item in [i for p in pages for i in p["Items"]]:
        ac.delete_configuration_profile(
            ApplicationId=app_id, ConfigurationProfileId=item["Id"], DeletionProtectionCheck="BYPASS"
        )
    ac.delete_application(ApplicationId=app_id)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateConfigurationProfile on an ssm-parameter:// location with no RetrievalRoleArn is
    refused with BadRequestException and stores nothing; the identical request naming a role allowed
    to read the parameter is created, as is a hosted profile.

    Reference: https://docs.aws.amazon.com/appconfig/latest/userguide/appconfig-creating-configuration-and-profile-iam-role.html
    """
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    parameter = ctx.unique_name("sim2real-ssmrole-param-")
    ssm.put_parameter(
        Name=parameter,
        Value='{"mode": "steady"}',
        Type="String",
        Tags=[{"Key": "sim2real", "Value": _LABELS["sim2real"]}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=parameter), "ParameterNotFound"))
    role_arn = _parameter_reader(
        ctx, iam, lambda partition: f"arn:{partition}:ssm:{ctx.region}:{ctx.account}:parameter/{parameter}"
    )

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-ssmrole-app-"), Tags=_LABELS)["Id"]
    assert _PROFILE_ID.fullmatch(app_id), f"CreateApplication answered Id {app_id!r}, not 4-7 [a-z0-9]"
    ctx.on_cleanup(
        _teardown(lambda: _remove_application(ac, app_id), "ResourceNotFoundException")
    )

    refused_name = ctx.unique_name("sim2real-ssmrole-ref-")
    location = f"ssm-parameter://{parameter}"
    got = _error_of(
        lambda: ac.create_configuration_profile(
            ApplicationId=app_id,
            Name=refused_name,
            LocationUri=location,
            Tags=_LABELS,
        )
    )
    assert got == (
        "BadRequestException",
        "1 validation error detected: Value null at 'retrievalRoleArn' failed to satisfy constraint: "
        f"Member must not be null if the request has the following uri: {location}",
    ), (
        f"an ssm-parameter location with no RetrievalRoleArn answered {got!r}"
    )

    hosted_name = ctx.unique_name("sim2real-ssmrole-host-")
    hosted_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=hosted_name, LocationUri="hosted", Tags=_LABELS
    )["Id"]
    assert _PROFILE_ID.fullmatch(hosted_id), f"CreateConfigurationProfile answered Id {hosted_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=hosted_id,
                DeletionProtectionCheck="BYPASS",
            ),
            "ResourceNotFoundException",
        )
    )

    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    listed = {(i["Name"], i["LocationUri"]) for p in pages for i in p["Items"]}
    assert listed == {(hosted_name, "hosted")}, (
        f"the application lists {sorted(listed)!r}; expected only the hosted profile"
    )

    # The identical ssm-parameter request, now naming a retrieval role, is accepted.
    twin_id = _profile_once_assumable(
        ac,
        ctx,
        ApplicationId=app_id,
        Name=refused_name,
        LocationUri=location,
        RetrievalRoleArn=role_arn,
        Tags=_LABELS,
    )["Id"]
    assert _PROFILE_ID.fullmatch(twin_id), f"CreateConfigurationProfile answered Id {twin_id!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: ac.delete_configuration_profile(
                ApplicationId=app_id,
                ConfigurationProfileId=twin_id,
                DeletionProtectionCheck="BYPASS",
            ),
            "ResourceNotFoundException",
        )
    )
    stored = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=twin_id)
    got_back = (stored["LocationUri"], stored.get("RetrievalRoleArn") == role_arn)
    assert got_back == (location, True), (
        f"the profile with a role reads back LocationUri {got_back[0]!r}, same role={got_back[1]}"
    )
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id)
    listed = {(i["Name"], i["LocationUri"]) for p in pages for i in p["Items"]}
    assert listed == {(hosted_name, "hosted"), (refused_name, location)}, (
        f"with the role the application lists {sorted(listed)!r}; expected the hosted and parameter profiles"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
