"""create-application-status-outside-enum-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-status-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]

# The generic customer-managed application provider every partition offers.
_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"


def _until(read, want, what):
    """Re-read up to ten times, a second apart, until ``read()`` equals ``want``; a list can trail a write."""
    seen = None
    for attempt in range(10):
        seen = read()
        if seen == want:
            return
        if attempt < 9:
            time.sleep(1)
    raise AssertionError(f"{what}: expected {want!r}, last read {seen!r}")


def _own_instance(ctx, sso):
    """Create this check's account instance, register its removal, and return it once ACTIVE."""
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"),
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["InstanceArn"]
    ctx.on_cleanup(lambda held=arn: _drop_instance(ctx, sso, held))
    assert re.fullmatch(r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}", arn), (
        f"CreateInstance answered an ARN of unexpected form: {arn!r}"
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    stop = time.monotonic() + max(30.0, min(240.0, left - 90.0))
    state = None
    while time.monotonic() < stop:
        state = sso.describe_instance(InstanceArn=arn).get("Status")
        if state == "ACTIVE":
            return arn
        if state in ("CREATE_FAILED", "DELETE_IN_PROGRESS"):
            raise AssertionError(f"the new instance reached {state!r}, not ACTIVE")
        time.sleep(2)
    raise AssertionError(f"the new instance never became ACTIVE; last status {state!r}")


def _drop_instance(ctx, sso, arn):
    """Delete the instance, then wait until ListInstances stops returning it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    left = ctx.time_left()
    left = 120.0 if left is None else left
    stop = time.monotonic() + max(20.0, left - 5.0)
    while True:
        still = [
            i.get("Status")
            for page in sso.get_paginator("list_instances").paginate()
            for i in page.get("Instances", [])
            if i.get("InstanceArn") == arn
        ]
        if not still:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"the deleted instance still lists with status {still!r}")
        time.sleep(2)

@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """CreateApplication refuses a Status outside ENABLED and DISABLED and creates nothing, while the
    same request with Status DISABLED creates an application that reads back DISABLED.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateApplication.html
    """
    sso = ctx.client("sso-admin")
    instance = _own_instance(ctx, sso)
    name = ctx.unique_name("sim2real-app-status-")

    def create(status):
        return sso.create_application(
            InstanceArn=instance,
            ApplicationProviderArn=_PROVIDER,
            Name=name,
            Status=status,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    try:
        stray = create("SUSPENDED")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda held=stray["ApplicationArn"]: _gone_application(sso, held))
        raise AssertionError(f"Status SUSPENDED was accepted: {stray!r}")
    assert got == (
        "ValidationException",
        "Value of input 'status' failed to satisfy constraint: Member must satisfy enum value set: [ENABLED, DISABLED]",
    ), f"CreateApplication with Status SUSPENDED: {got!r}"

    def apps():
        return [
            a.get("Name")
            for page in sso.get_paginator("list_applications").paginate(InstanceArn=instance)
            for a in page.get("Applications", [])
        ]

    assert apps() == [], f"the refused create left applications on the new instance: {apps()!r}"

    app = create("DISABLED")["ApplicationArn"]
    ctx.on_cleanup(lambda held=app: _gone_application(sso, held))
    instance_id = instance.rsplit("/", 1)[1]
    assert re.fullmatch(
        rf"arn:aws(-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}",
        app,
    ), f"CreateApplication answered an ARN of unexpected form: {app!r}"
    described = sso.describe_application(ApplicationArn=app)
    assert (described["Name"], described["Status"]) == (name, "DISABLED"), f"the created application: {described!r}"
    _until(apps, [name], "ListApplications on the new instance")


def _gone_application(sso, arn):
    """A teardown that deletes the application; only its not-found answer counts as already gone."""
    try:
        sso.delete_application(ApplicationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
