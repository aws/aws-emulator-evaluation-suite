"""deleted-group-application-assignment-left-until-removed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-group-application-assignment-left-until-removed"
GROUP = "lifecycle"
SERVICES = ["identitystore", "sso-admin"]

_CUSTOM_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"
_RESOURCE_ID = (r"([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-"
                r"[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}")
_INSTANCE_ARN = r"arn:[^:]+:sso:::instance/ssoins-[0-9a-f]{16}"
_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _first_refusal(fn, budget_s):
    """Poll ``fn`` every 2 s until it is refused and return that error; a change seen late is legal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            return exc
        if time.monotonic() > deadline:
            raise AssertionError(f"still answered {budget_s:.0f}s after the delete: {result!r}")
        time.sleep(2)


def _cap(ctx, wanted_s):
    """A poll deadline of ``wanted_s`` seconds, shortened to what the runner budget leaves."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _create_instance(ctx, sso, budget_s):
    """CreateInstance, retried every 2 s while an earlier instance's service-linked role is still
    being deleted, the one ConflictException AWS asks to try again later."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return sso.create_instance(
                Name=ctx.unique_name("sim2real-idc-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
            )["InstanceArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "ConflictException"
                    or "Service-linked role is being processed" not in err.get("Message", "")
                    or time.monotonic() > deadline):
                raise
        time.sleep(2)


def _instance_arns(sso):
    """Every Identity Center instance ARN the account lists, across all pages."""
    pages = sso.get_paginator("list_instances").paginate()
    return {i["InstanceArn"] for page in pages for i in page["Instances"]}


def _remove_instance(sso, arn, budget_s):
    """Delete the instance, then poll ListInstances until it is no longer listed."""
    if arn in _instance_arns(sso):
        sso.delete_instance(InstanceArn=arn)
    deadline = time.monotonic() + budget_s
    while arn in _instance_arns(sso):
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still listed {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _assigned_principals(sso, app_arn):
    """(PrincipalType, PrincipalId) of every assignment the application lists, all pages."""
    pages = sso.get_paginator("list_application_assignments").paginate(ApplicationArn=app_arn)
    return {(a["PrincipalType"], a["PrincipalId"])
            for page in pages for a in page["ApplicationAssignments"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """Deleting an identity store group does not remove its application assignment: the
    application still lists and describes it until DeleteApplicationAssignment removes it,
    while a lookup by the deleted group as principal is refused as an unknown group."""
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")

    instance_arn = _create_instance(ctx, sso, _cap(ctx, 120.0))
    ctx.on_cleanup(lambda: _remove_instance(sso, instance_arn, 120.0))
    assert re.fullmatch(_INSTANCE_ARN, instance_arn), (
        f"CreateInstance InstanceArn {instance_arn!r} is not an sso instance ARN"
    )
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while (inst := sso.describe_instance(InstanceArn=instance_arn))["Status"] != "ACTIVE":
        assert inst["Status"] == "CREATE_IN_PROGRESS", f"instance reached {inst['Status']!r}"
        assert time.monotonic() < deadline, "instance not ACTIVE within the poll deadline"
        time.sleep(2)
    store_id = inst["IdentityStoreId"]
    assert re.fullmatch(_STORE_ID, store_id), (
        f"DescribeInstance IdentityStoreId {store_id!r} is not an identity store id"
    )

    app_arn = sso.create_application(
        InstanceArn=instance_arn, ApplicationProviderArn=_CUSTOM_PROVIDER,
        Name=ctx.unique_name("sim2real-app-"), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationArn"]
    ctx.on_cleanup(_teardown(lambda: sso.delete_application(ApplicationArn=app_arn),
                             "ResourceNotFoundException"))
    app_form = (rf"arn:[^:]+:sso::{ctx.account}:application/"
                rf"{re.escape(instance_arn.rsplit('/', 1)[1])}/apl-[a-zA-Z0-9]{{16}}")
    assert re.fullmatch(app_form, app_arn), (
        f"CreateApplication ApplicationArn {app_arn!r} is not this instance's application ARN"
    )

    groups = {}
    for role in ("leaving", "staying"):
        gid = ids.create_group(
            IdentityStoreId=store_id, DisplayName=ctx.unique_name(f"sim2real-{role}-")
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: ids.delete_group(IdentityStoreId=store_id, GroupId=g),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(_RESOURCE_ID, gid), f"CreateGroup GroupId {gid!r} is not a store id"
        sso.create_application_assignment(ApplicationArn=app_arn, PrincipalId=gid,
                                          PrincipalType="GROUP")
        ctx.on_cleanup(_teardown(
            lambda g=gid: sso.delete_application_assignment(
                ApplicationArn=app_arn, PrincipalId=g, PrincipalType="GROUP"),
            "ResourceNotFoundException"))
        groups[role] = gid
    leaving, staying = groups["leaving"], groups["staying"]
    assert leaving != staying, "CreateGroup returned the same GroupId for two groups"

    both = {("GROUP", leaving), ("GROUP", staying)}
    assert _assigned_principals(sso, app_arn) == both, (
        "ListApplicationAssignments does not list exactly the two assigned groups"
    )

    ids.delete_group(IdentityStoreId=store_id, GroupId=leaving)
    missing = _first_refusal(
        lambda: ids.describe_group(IdentityStoreId=store_id, GroupId=leaving), _cap(ctx, 60.0)
    )
    assert missing.response["Error"]["Code"] == "ResourceNotFoundException", (
        f"DescribeGroup on the deleted group: {missing.response['Error']['Code']}"
    )
    assert missing.response["Error"].get("Message") == "Group not found", (
        f"DescribeGroup on the deleted group said {missing.response['Error'].get('Message')!r}"
    )

    assert _assigned_principals(sso, app_arn) == both, (
        "after DeleteGroup the application no longer lists both group assignments"
    )
    kept = sso.describe_application_assignment(
        ApplicationArn=app_arn, PrincipalId=leaving, PrincipalType="GROUP"
    )
    assert (kept["PrincipalId"], kept["PrincipalType"]) == (leaving, "GROUP"), (
        "DescribeApplicationAssignment for the deleted group answered for another principal"
    )
    for_sibling = sso.list_application_assignments_for_principal(
        InstanceArn=instance_arn, PrincipalId=staying, PrincipalType="GROUP"
    )["ApplicationAssignments"]
    assert [a["ApplicationArn"] for a in for_sibling] == [app_arn], (
        f"ListApplicationAssignmentsForPrincipal for the live group lists {len(for_sibling)} "
        "applications, expected exactly the one it was assigned"
    )
    unresolved = _first_refusal(
        lambda: sso.list_application_assignments_for_principal(
            InstanceArn=instance_arn, PrincipalId=leaving, PrincipalType="GROUP"),
        _cap(ctx, 60.0),
    )
    assert unresolved.response["Error"]["Code"] == "ResourceNotFoundException", (
        f"ListApplicationAssignmentsForPrincipal for the deleted group: "
        f"{unresolved.response['Error']['Code']}"
    )
    expected = f"Unable to find the group with groupId {leaving} in identity store {store_id}."
    assert unresolved.response["Error"].get("Message") == expected, (
        "ListApplicationAssignmentsForPrincipal for the deleted group said "
        f"{unresolved.response['Error'].get('Message')!r}"
    )

    sso.delete_application_assignment(ApplicationArn=app_arn, PrincipalId=leaving,
                                      PrincipalType="GROUP")
    removed = _first_refusal(
        lambda: sso.describe_application_assignment(
            ApplicationArn=app_arn, PrincipalId=leaving, PrincipalType="GROUP"),
        _cap(ctx, 60.0),
    )
    assert removed.response["Error"]["Code"] == "ResourceNotFoundException", (
        f"DescribeApplicationAssignment after its delete: {removed.response['Error']['Code']}"
    )
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while (left := _assigned_principals(sso, app_arn)) != {("GROUP", staying)}:
        assert left == both and time.monotonic() < deadline, (
            "after DeleteApplicationAssignment the application does not list only the sibling group"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
