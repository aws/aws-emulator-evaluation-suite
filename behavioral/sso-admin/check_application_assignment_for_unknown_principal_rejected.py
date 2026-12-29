"""application-assignment-for-unknown-principal-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "application-assignment-for-unknown-principal-rejected"
GROUP = "rejected-inputs"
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






def _once_visible(fn, attempts: int = 10):
    """Call ``fn`` until a just-created resource is visible to it, at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt * 0.5, 4))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateApplicationAssignment for a well-formed group id the instance's identity store does not hold fails
    with ResourceNotFoundException and stores nothing, while the same call for a real group succeeds.
    """
    sso = ctx.client("sso-admin")
    ids = ctx.client("identitystore")
    instance = _own_instance(ctx, sso)
    store = instance["IdentityStoreId"]
    app = _app(ctx, sso, instance["InstanceArn"])

    group_id = ids.create_group(IdentityStoreId=store, DisplayName=ctx.unique_name("sim2real-behav-grp-"))["GroupId"]
    ctx.on_cleanup(
        _teardown(lambda g=group_id: ids.delete_group(IdentityStoreId=store, GroupId=g), "ResourceNotFoundException")
    )
    assert re.fullmatch(_GROUP_ID, group_id), f"CreateGroup returned a GroupId off its pattern: {group_id!r}"
    # The unknown id differs from the real one only in its last 12 hex digits.
    unknown = group_id[:-12] + ("0" * 12 if group_id[-12:] != "0" * 12 else "1" * 12)

    ctx.on_cleanup(
        _teardown(
            lambda: sso.delete_application_assignment(ApplicationArn=app, PrincipalId=unknown, PrincipalType="GROUP"),
            "ResourceNotFoundException",
        )
    )
    refused = _refusal(
        lambda: sso.create_application_assignment(ApplicationArn=app, PrincipalId=unknown, PrincipalType="GROUP")
    )
    assert refused == ("ResourceNotFoundException", ""), f"assignment for an unknown group: {refused!r}"
    described = _refusal(
        lambda: sso.describe_application_assignment(ApplicationArn=app, PrincipalId=unknown, PrincipalType="GROUP")
    )
    assert described == ("ResourceNotFoundException", ""), f"DescribeApplicationAssignment of the refused one: {described!r}"

    sso.create_application_assignment(ApplicationArn=app, PrincipalId=group_id, PrincipalType="GROUP")
    ctx.on_cleanup(
        _teardown(
            lambda: sso.delete_application_assignment(ApplicationArn=app, PrincipalId=group_id, PrincipalType="GROUP"),
            "ResourceNotFoundException",
        )
    )
    got = _once_visible(
        lambda: sso.describe_application_assignment(ApplicationArn=app, PrincipalId=group_id, PrincipalType="GROUP")
    )
    assert (got["ApplicationArn"], got["PrincipalId"], got["PrincipalType"]) == (app, group_id, "GROUP"), (
        f"DescribeApplicationAssignment of the real group: {got!r}"
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 90)))
    while True:
        principals = set()
        for page in sso.get_paginator("list_application_assignments").paginate(ApplicationArn=app):
            principals.update(a["PrincipalId"] for a in page["ApplicationAssignments"])
        if group_id in principals or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert principals == {group_id}, f"the application lists {sorted(principals)!r}, expected only the real group"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
