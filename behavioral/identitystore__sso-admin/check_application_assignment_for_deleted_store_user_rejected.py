"""application-assignment-for-deleted-store-user-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-assignment-for-deleted-store-user-rejected"
GROUP = "negative"
SERVICES = ["identitystore", "sso-admin"]

_CUSTOM_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"
_RESOURCE_ID = (r"([0-9a-f]{10}-)?[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-"
                r"[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}")
_INSTANCE_ARN = r"arn:[^:]+:sso:::instance/ssoins-[0-9a-f]{16}"
_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _expect_aws_error(fn, *codes):
    """Call ``fn``, which AWS must refuse with one of ``codes``; return the ``ClientError``.

    A wrong code fails raised from the original error, so the failure keeps AWS's answer.
    """
    try:
        result = fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in codes:
            return exc
        raise AssertionError(
            f"expected {' or '.join(codes)}, got {exc.response['Error']['Code']}"
        ) from exc
    raise AssertionError(f"expected {' or '.join(codes)}, but the call succeeded: {result!r}")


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


def _assigned_users(sso, app_arn):
    """PrincipalId of every USER assignment the application lists, across all pages."""
    pages = sso.get_paginator("list_application_assignments").paginate(ApplicationArn=app_arn)
    return {a["PrincipalId"] for page in pages for a in page["ApplicationAssignments"]
            if a["PrincipalType"] == "USER"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateApplicationAssignment resolves a USER principal in the instance's identity store:
    a user deleted from the store is refused as not found and never listed, while a live user
    of the same store is assigned and listed."""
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

    users = {}
    for role, given in (("kept", "Jane"), ("removed", "John")):
        name = ctx.unique_name(f"sim2real-{role}-")
        uid = ids.create_user(
            IdentityStoreId=store_id, UserName=name, DisplayName=name,
            Name={"GivenName": given, "FamilyName": "Doe"},
        )["UserId"]
        ctx.on_cleanup(_teardown(lambda u=uid: ids.delete_user(IdentityStoreId=store_id, UserId=u),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(_RESOURCE_ID, uid), f"CreateUser UserId {uid!r} is not a store id"
        users[role] = uid
    kept, removed = users["kept"], users["removed"]
    assert kept != removed, "CreateUser returned the same UserId for two users"

    ids.delete_user(IdentityStoreId=store_id, UserId=removed)
    gone = _first_refusal(lambda: ids.describe_user(IdentityStoreId=store_id, UserId=removed),
                          _cap(ctx, 60.0))
    assert gone.response["Error"]["Code"] == "ResourceNotFoundException", (
        f"DescribeUser on the deleted user: {gone.response['Error']['Code']}"
    )

    try:
        refused = _expect_aws_error(
            lambda: sso.create_application_assignment(
                ApplicationArn=app_arn, PrincipalId=removed, PrincipalType="USER"),
            "ResourceNotFoundException",
        )
    finally:
        ctx.on_cleanup(_teardown(
            lambda: sso.delete_application_assignment(
                ApplicationArn=app_arn, PrincipalId=removed, PrincipalType="USER"),
            "ResourceNotFoundException"))
    message = refused.response["Error"].get("Message")
    assert message == "", f"CreateApplicationAssignment for the deleted user said {message!r}"
    assert removed not in _assigned_users(sso, app_arn), (
        "the refused assignment of the deleted user is listed on the application"
    )

    sso.create_application_assignment(ApplicationArn=app_arn, PrincipalId=kept,
                                      PrincipalType="USER")
    ctx.on_cleanup(_teardown(
        lambda: sso.delete_application_assignment(
            ApplicationArn=app_arn, PrincipalId=kept, PrincipalType="USER"),
        "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 60.0)
    while (listed := _assigned_users(sso, app_arn)) != {kept}:
        assert not listed and time.monotonic() < deadline, (
            "the application does not list exactly the live user's assignment"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
