"""integration-association-with-deleted-application-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-association-with-deleted-application-rejected"
GROUP = "associations"
SERVICES = ["appintegrations", "connect"]

_GONE = ("ResourceNotFoundException",)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _settled_status(connect, iid, budget_s):
    """The instance's status once it has left CREATION_IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _retire_instance(connect, iid, budget_s=300.0):
    """DeleteInstance and read it until DescribeInstance no longer finds it."""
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


def _application_links(connect, iid):
    """(association id, integration ARN) of every APPLICATION association on the instance."""
    links = []
    for page in connect.get_paginator("list_integration_associations").paginate(
        InstanceId=iid, IntegrationType="APPLICATION"
    ):
        links.extend((s["IntegrationAssociationId"], s["IntegrationArn"])
                     for s in page["IntegrationAssociationSummaryList"])
    return links


def _new_application(ctx, appi, stem, label):
    app = appi.create_application(
        Name=ctx.unique_name(f"sim2real-xsvc-{stem}-"),
        Namespace=ctx.unique_name(f"s2r-{stem}-")[:32],
        ApplicationSourceConfig={"ExternalUrlConfig": {"AccessUrl": f"https://example.com/{stem}"}},
        Tags=label,
    )
    ctx.on_cleanup(_teardown(lambda: appi.delete_application(Arn=app["Arn"]), *_GONE))
    assert re.fullmatch(_UUID, app["Id"]), f"CreateApplication returned an Id not shaped as a UUID: {app['Id']!r}"
    assert app["Arn"] == f"arn:aws:app-integrations:{ctx.region}:{ctx.account}:application/{app['Id']}", (
        f"CreateApplication returned an Arn not built from its Region, account and Id: {app['Arn']!r}"
    )
    return app


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Connect refuses an APPLICATION integration association naming an AppIntegrations application
    that was deleted, and adds nothing to the instance, while a live application associates.
    """
    appi = ctx.client("appintegrations")
    connect = ctx.client("connect")
    label = {"sim2real": CHECK}

    live = _new_application(ctx, appi, "live", label)
    removed = _new_application(ctx, appi, "gone", label)
    appi.delete_application(Arn=removed["Arn"])
    code, message = _refusal(lambda: appi.get_application(Arn=removed["Arn"]))
    assert (code, message) == (
        "ResourceNotFoundException",
        f"Could not find Application with identifier: {removed['Arn']}.",
    ), f"GetApplication of the deleted application answered {(code, message)!r}"

    iid = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-link-").lower()[:40],
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags=label,
    )["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance returned an Id not shaped as a UUID: {iid!r}"
    status = _settled_status(connect, iid, _budget(ctx, 600.0))
    assert status == "ACTIVE", f"the Connect instance settled in {status!r}, expected 'ACTIVE'"

    # Undo any association a wrongly accepted request would leave on the instance.
    def _unlink_removed() -> None:
        for link_id, arn in _application_links(connect, iid):
            if arn == removed["Arn"]:
                connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=link_id)

    ctx.on_cleanup(_teardown(_unlink_removed, *_GONE))
    code, message = _refusal(
        lambda: connect.create_integration_association(
            InstanceId=iid, IntegrationType="APPLICATION", IntegrationArn=removed["Arn"], Tags=label
        )
    )
    # The message carries the request id of AppIntegrations' own lookup, which only the answer holds.
    lookup = re.search(r"; Request ID: ([^;]*); ", message)
    lookup_id = lookup.group(1) if lookup else ""
    assert re.fullmatch(_UUID, lookup_id), f"the refusal carries no lookup request id: {message!r}"
    missing = f"Could not find Application with identifier: {removed['Arn']}."
    assert (code, message) == (
        "InvalidRequestException",
        f"Unable to validate IntegrationArn: {removed['Arn']} due to exception: {missing} "
        "(Service: AmazonAppIntegrationService; Status Code: 404; Error Code: ResourceNotFoundException; "
        f"Request ID: {lookup_id}; Proxy: null)",
    ), f"associating the deleted application answered {(code, message)!r}"

    link_id = connect.create_integration_association(
        InstanceId=iid, IntegrationType="APPLICATION", IntegrationArn=live["Arn"], Tags=label
    )["IntegrationAssociationId"]
    ctx.on_cleanup(
        _teardown(lambda: connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=link_id),
                  *_GONE)
    )
    assert re.fullmatch(_UUID, link_id), f"the integration association id is not shaped as a UUID: {link_id!r}"

    stop = time.monotonic() + _budget(ctx, 60.0)
    while True:
        links = _application_links(connect, iid)
        if links or time.monotonic() > stop:
            break
        time.sleep(2)
    assert links == [(link_id, live["Arn"])], f"the instance lists APPLICATION associations {links!r}"
    stop = time.monotonic() + _budget(ctx, 60.0)
    while True:
        clients = []
        for page in appi.get_paginator("list_application_associations").paginate(ApplicationId=live["Id"]):
            clients.extend(a["ClientId"] for a in page["ApplicationAssociations"])
        if clients or time.monotonic() > stop:
            break
        time.sleep(2)
    assert clients == ["connect.amazonaws.com"], f"the live application lists association clients {clients!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
