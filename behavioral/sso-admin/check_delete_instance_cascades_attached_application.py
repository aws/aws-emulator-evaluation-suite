"""delete-instance-cascades-attached-application."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "delete-instance-cascades-attached-application"
GROUP = "instance-lifecycle"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}"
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


def _refused_when_gone(ctx, fn) -> tuple[str, str]:
    """Poll ``fn`` until it is refused: a deletion may take a moment to reach every reader."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 90)))
    while True:
        try:
            result = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"still served after its instance was deleted: {result!r}")
        time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """DeleteInstance is accepted while an application is still attached, and the application goes with it:
    once the instance leaves ListInstances, DescribeApplication and DeleteApplication both answer
    ResourceNotFoundException for the application's ARN.
    """
    sso = ctx.client("sso-admin")
    instance_arn = _own_instance(ctx, sso)["InstanceArn"]
    app = _app(ctx, sso, instance_arn)
    described = _once_visible(lambda: sso.describe_application(ApplicationArn=app))
    assert described["ApplicationArn"] == app and described["InstanceArn"] == instance_arn, (
        f"DescribeApplication before the delete: {described!r}"
    )
    assert instance_arn in _listed_instances(sso), "the new instance is missing from ListInstances"

    sso.delete_instance(InstanceArn=instance_arn)
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 120)))
    while instance_arn in _listed_instances(sso):
        if time.monotonic() > deadline:
            raise AssertionError("the deleted instance is still in ListInstances")
        time.sleep(2)

    gone = f"No resource found for application arn: {app}"
    got = _refused_when_gone(ctx, lambda: sso.describe_application(ApplicationArn=app))
    assert got == ("ResourceNotFoundException", gone), f"DescribeApplication after DeleteInstance: {got!r}"
    redelete = _refusal(lambda: sso.delete_application(ApplicationArn=app))
    assert redelete == ("ResourceNotFoundException", gone), f"DeleteApplication after DeleteInstance: {redelete!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
