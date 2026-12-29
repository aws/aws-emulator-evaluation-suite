"""delete-application-associated-with-connect-instance-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-application-associated-with-connect-instance-rejected"
GROUP = "associations"
SERVICES = ["appintegrations", "connect"]

_GONE = ("ResourceNotFoundException",)
_UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {result!r}")


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _instance_ready(connect, iid, budget_s):
    """Read the instance until it leaves CREATION_IN_PROGRESS and return that status."""
    stop = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _drop_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then read until the instance is reported missing."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _association_clients(appi, app_id):
    found = set()
    for page in appi.get_paginator("list_application_associations").paginate(ApplicationId=app_id):
        found.update(a["ClientId"] for a in page["ApplicationAssociations"])
    return found


def _poll_clients(appi, app_id, want, budget_s):
    """Read the application's association clients until they equal ``want``."""
    stop = time.monotonic() + budget_s
    while True:
        seen = _association_clients(appi, app_id)
        if seen == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"application association clients stayed {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteApplication is refused while a Connect instance holds an association to the application,
    and the application is unchanged; once Connect drops the association the same delete succeeds.
    """
    appi = ctx.client("appintegrations")
    connect = ctx.client("connect")
    label = {"sim2real": CHECK}

    name = ctx.unique_name("sim2real-xsvc-held-")
    created = appi.create_application(
        Name=name,
        Namespace=ctx.unique_name("s2r-held-")[:32],
        Description="held by a Connect instance",
        ApplicationSourceConfig={"ExternalUrlConfig": {"AccessUrl": "https://example.com/held"}},
        Tags=label,
    )
    app_arn, app_id = created["Arn"], created["Id"]
    ctx.on_cleanup(_teardown(lambda: appi.delete_application(Arn=app_arn), *_GONE))
    assert re.fullmatch(_UUID, app_id), f"CreateApplication returned an Id not shaped as a UUID: {app_id!r}"
    assert app_arn == f"arn:aws:app-integrations:{ctx.region}:{ctx.account}:application/{app_id}", (
        f"CreateApplication returned an Arn not built from its Region, account and Id: {app_arn!r}"
    )

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-held-").lower()[:40],
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags=label,
    )
    iid = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance returned an Id not shaped as a UUID: {iid!r}"
    status = _instance_ready(connect, iid, _budget(ctx, 600.0))
    assert status == "ACTIVE", f"the Connect instance settled in {status!r}, expected 'ACTIVE'"

    assoc_id = connect.create_integration_association(
        InstanceId=iid, IntegrationType="APPLICATION", IntegrationArn=app_arn, Tags=label
    )["IntegrationAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=assoc_id),
            *_GONE,
        )
    )
    assert re.fullmatch(_UUID, assoc_id), f"the integration association id is not shaped as a UUID: {assoc_id!r}"
    _poll_clients(appi, app_id, {"connect.amazonaws.com"}, _budget(ctx, 60.0))

    code, message = _refusal(lambda: appi.delete_application(Arn=app_arn))
    assert (code, message) == (
        "InvalidRequestException",
        f"Failed to delete Application with name: {name}. "
        "An Application with ApplicationAssociations cannot be deleted.",
    ), f"DeleteApplication of an associated application answered {(code, message)!r}"

    kept = appi.get_application(Arn=app_arn)
    assert (kept["Name"], kept["Description"]) == (name, "held by a Connect instance"), (
        f"the refused delete left the application as {(kept['Name'], kept.get('Description'))!r}"
    )
    assert _association_clients(appi, app_id) == {"connect.amazonaws.com"}, (
        "the refused delete removed the application's Connect association"
    )

    connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=assoc_id)
    _poll_clients(appi, app_id, set(), _budget(ctx, 120.0))

    appi.delete_application(Arn=app_arn)
    code, message = _refusal(lambda: appi.get_application(Arn=app_arn))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Could not find Application with identifier: {app_arn}.",
    ), f"GetApplication after the delete answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
