"""list-application-assignments-for-principal-filter-scopes-one-application."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-application-assignments-for-principal-filter-scopes-one-application"
GROUP = "application-assignments"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}"
_GROUP_ID = r"([0-9a-f]{10}-|)[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
_CUSTOM_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_instances(sso) -> set[str]:
    arns: set[str] = set()
    for page in sso.get_paginator("list_instances").paginate():
        arns.update(i["InstanceArn"] for i in page["Instances"])
    return arns


def _remove_instance(sso, arn: str, budget_s: float = 240.0) -> None:
    """Delete the instance unless it is already unlisted, then wait until ListInstances drops it."""
    if arn in _listed_instances(sso):
        sso.delete_instance(InstanceArn=arn)
    deadline = time.monotonic() + budget_s
    while arn in _listed_instances(sso):
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still listed {budget_s}s after DeleteInstance")
        time.sleep(2)


def _own_instance(ctx, sso) -> dict:
    """Create this check's account instance and wait for it to report ACTIVE."""
    name = ctx.unique_name("sim2real-behav-idc-")
    for attempt in range(10):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A just-deleted instance's service-linked role is removed in the background; AWS asks to retry.
            err = exc.response["Error"]
            if err["Code"] != "ConflictException" or "Service-linked role is being processed" not in err.get(
                "Message", ""
            ) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda a=arn: _remove_instance(sso, a))
    assert re.fullmatch(_INSTANCE_ARN, arn), f"CreateInstance returned an ARN off its pattern: {arn!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(30.0, min(180.0, left - 120)))
    while True:
        described = sso.describe_instance(InstanceArn=arn)
        if described["Status"] == "ACTIVE":
            return described
        if described["Status"] == "CREATE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"instance did not reach ACTIVE: last status {described['Status']!r}")
        time.sleep(2)


def _app(ctx, sso, instance_arn: str) -> str:
    arn = sso.create_application(
        InstanceArn=instance_arn,
        ApplicationProviderArn=_CUSTOM_PROVIDER,
        Name=ctx.unique_name("sim2real-behav-app-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sso.delete_application(ApplicationArn=a), "ResourceNotFoundException"))
    instance_id = instance_arn.rsplit("/", 1)[-1]
    assert re.fullmatch(
        rf"arn:aws(-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}", arn
    ), f"CreateApplication returned an ARN off its pattern: {arn!r}"
    return arn


def _apps_for(sso, instance_arn: str, group_id: str, **filt) -> set[str]:
    kwargs = {"InstanceArn": instance_arn, "PrincipalId": group_id, "PrincipalType": "GROUP"}
    if filt:
        kwargs["Filter"] = filt
    found: set[str] = set()
    for page in sso.get_paginator("list_application_assignments_for_principal").paginate(**kwargs):
        for a in page["ApplicationAssignments"]:
            assert a["PrincipalId"] == group_id and a["PrincipalType"] == "GROUP", f"foreign principal listed: {a!r}"
            found.add(a["ApplicationArn"])
    return found


def _until(ctx, read, want, what: str):
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 90)))
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {sorted(want)!r}, still {sorted(got)!r}")
        time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """A group assigned to two applications is listed for both without a filter and for exactly one when
    Filter.ApplicationArn names it; removing one assignment empties only that application's filtered view.
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    instance = _own_instance(ctx, sso)
    instance_arn, store = instance["InstanceArn"], instance["IdentityStoreId"]

    group_id = ids.create_group(IdentityStoreId=store, DisplayName=ctx.unique_name("sim2real-behav-grp-"))["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: ids.delete_group(IdentityStoreId=store, GroupId=g), "ResourceNotFoundException")
    )
    assert re.fullmatch(_GROUP_ID, group_id), f"CreateGroup returned a GroupId off its pattern: {group_id!r}"

    first, second = _app(ctx, sso, instance_arn), _app(ctx, sso, instance_arn)
    for app in (first, second):
        sso.create_application_assignment(ApplicationArn=app, PrincipalId=group_id, PrincipalType="GROUP")
        ctx.on_cleanup(
            _teardown(
                lambda a=app: sso.delete_application_assignment(
                    ApplicationArn=a, PrincipalId=group_id, PrincipalType="GROUP"
                ),
                "ResourceNotFoundException",
            )
        )

    both = {first, second}
    _until(ctx, lambda: _apps_for(sso, instance_arn, group_id), both, "unfiltered assignments for the group")
    for app in (first, second):
        _until(
            ctx,
            lambda a=app: _apps_for(sso, instance_arn, group_id, ApplicationArn=a),
            {app},
            "assignments filtered to one application",
        )

    sso.delete_application_assignment(ApplicationArn=first, PrincipalId=group_id, PrincipalType="GROUP")
    _until(
        ctx,
        lambda: _apps_for(sso, instance_arn, group_id, ApplicationArn=first),
        set(),
        "filtered assignments after removing the first",
    )
    _until(
        ctx,
        lambda: _apps_for(sso, instance_arn, group_id, ApplicationArn=second),
        {second},
        "the second application's filtered assignments after removing the first",
    )
    _until(ctx, lambda: _apps_for(sso, instance_arn, group_id), {second}, "unfiltered assignments after removing the first")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
