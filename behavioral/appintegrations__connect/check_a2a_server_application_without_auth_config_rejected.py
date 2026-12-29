"""a2a-server-application-without-auth-config-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "a2a-server-application-without-auth-config-rejected"
GROUP = "external-agent"
SERVICES = ["appintegrations", "connect"]

_GONE = ("ResourceNotFoundException",)
_AGENT_URL = "wss://agent.example.com"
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


def _application_names(appi):
    names = set()
    for page in appi.get_paginator("list_applications").paginate():
        names.update(a["Name"] for a in page["Applications"])
    return names


def _clients_of(appi, app_id, budget_s):
    """ClientIds of the application's associations, read until at least one is listed."""
    stop = time.monotonic() + budget_s
    while True:
        seen = set()
        for page in appi.get_paginator("list_application_associations").paginate(ApplicationId=app_id):
            seen.update(a["ClientId"] for a in page["ApplicationAssociations"])
        if seen or time.monotonic() > stop:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateApplication refuses an A2A_SERVER application without AuthConfig and persists nothing;
    the same request with AuthConfig is created and Connect associates it with an instance.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/a2a-setup-external.html
    """
    appi = ctx.client("appintegrations")
    connect = ctx.client("connect")
    label = {"sim2real": CHECK}

    name = ctx.unique_name("sim2real-xsvc-agent-")
    namespace = ctx.unique_name("s2r-agent-")[:32]
    request = dict(
        Name=name,
        Namespace=namespace,
        ApplicationSourceConfig={"ExternalUrlConfig": {"AccessUrl": _AGENT_URL}},
        ApplicationType="A2A_SERVER",
        Tags=label,
    )

    # A wrongly accepted request would leave an application behind under this name.
    def _drop_by_name() -> None:
        for page in appi.get_paginator("list_applications").paginate():
            for app in page["Applications"]:
                if app["Name"] == name:
                    _teardown(lambda a=app["Arn"]: appi.delete_application(Arn=a), *_GONE)()

    ctx.on_cleanup(_drop_by_name)

    code, message = _refusal(lambda: appi.create_application(**request))
    assert (code, message) == (
        "InvalidRequestException",
        "AuthConfig is required for A2A server applications.",
    ), f"CreateApplication of an A2A_SERVER without AuthConfig answered {(code, message)!r}"

    listed = _application_names(appi)
    assert name not in listed, f"the refused application {name!r} is listed by ListApplications"

    created = appi.create_application(**request, AuthConfig={"AuthType": "CONNECT_JWT"})
    app_arn, app_id = created["Arn"], created["Id"]
    ctx.on_cleanup(_teardown(lambda: appi.delete_application(Arn=app_arn), *_GONE))
    assert re.fullmatch(_UUID, app_id), f"CreateApplication returned an Id not shaped as a UUID: {app_id!r}"
    assert app_arn == f"arn:aws:app-integrations:{ctx.region}:{ctx.account}:application/{app_id}", (
        f"CreateApplication returned an Arn not built from its Region, account and Id: {app_arn!r}"
    )

    got = appi.get_application(Arn=app_arn)
    assert got["ApplicationType"] == "A2A_SERVER", f"ApplicationType read back {got.get('ApplicationType')!r}"
    assert got.get("AuthConfig") == {"AuthType": "CONNECT_JWT"}, f"AuthConfig read back {got.get('AuthConfig')!r}"
    assert (got["Name"], got["Namespace"]) == (name, namespace), (
        f"the accepted application reads back as {(got['Name'], got['Namespace'])!r}"
    )
    stop = time.monotonic() + _budget(ctx, 60.0)
    while name not in _application_names(appi):
        assert time.monotonic() < stop, f"ListApplications never listed the created application {name!r}"
        time.sleep(2)

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-agent-").lower()[:40],
        InboundCallsEnabled=False,
        OutboundCallsEnabled=False,
        Tags=label,
    )
    iid = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance returned an Id not shaped as a UUID: {iid!r}"
    status = _instance_ready(connect, iid, _budget(ctx, 600.0))
    assert status == "ACTIVE", f"the Connect instance settled in {status!r}, expected 'ACTIVE'"

    assoc = connect.create_integration_association(
        InstanceId=iid, IntegrationType="APPLICATION", IntegrationArn=app_arn, Tags=label
    )
    assoc_id = assoc["IntegrationAssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_integration_association(InstanceId=iid, IntegrationAssociationId=assoc_id),
            *_GONE,
        )
    )
    assert re.fullmatch(_UUID, assoc_id), f"the integration association id is not shaped as a UUID: {assoc_id!r}"

    on_connect = [
        s
        for page in connect.get_paginator("list_integration_associations").paginate(
            InstanceId=iid, IntegrationType="APPLICATION"
        )
        for s in page["IntegrationAssociationSummaryList"]
        if s["IntegrationAssociationId"] == assoc_id
    ]
    assert [s["IntegrationArn"] for s in on_connect] == [app_arn], (
        f"Connect lists the association with integration ARNs {[s['IntegrationArn'] for s in on_connect]!r}"
    )
    clients = _clients_of(appi, app_id, _budget(ctx, 60.0))
    assert clients == {"connect.amazonaws.com"}, (
        f"AppIntegrations lists the A2A application's association clients as {sorted(clients)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
