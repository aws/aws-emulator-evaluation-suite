"""endpoint-accepts-advertised-settings-as-connection-attributes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-accepts-advertised-settings-as-connection-attributes"
GROUP = "endpoint-settings"
SERVICES = ["dms"]

_NOT_FOUND = "No Endpoints found matching provided filters"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _advertised(dms, engine: str) -> dict:
    """Every endpoint setting DMS advertises for ``engine``, keyed by name, across all pages."""
    found: dict = {}
    marker = None
    while True:
        kwargs = {"EngineName": engine, "MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        page = dms.describe_endpoint_settings(**kwargs)
        for setting in page["EndpointSettings"]:
            found[setting["Name"]] = setting
        marker = page.get("Marker")
        if not marker:
            return found


def _attribute(setting_name: str) -> str:
    """The connection-attribute key for a setting: its name with the first letter lowered."""
    return setting_name[:1].lower() + setting_name[1:]


def _lookup(dms, arn: str):
    """The endpoints a filter on ``arn`` returns, or the refusal's (code, message)."""
    try:
        return dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])[
            "Endpoints"
        ]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _delete_and_wait(ctx, dms, arn: str) -> tuple:
    """Delete the endpoint and poll its filtered read until it is refused as not found."""
    dms.delete_endpoint(EndpointArn=arn)
    deadline = time.monotonic() + max(30.0, min(240.0, ctx.time_left() - 30.0))
    while True:
        seen = _lookup(dms, arn)
        if isinstance(seen, tuple):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint still read back after its delete: {seen!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Settings DMS advertises for PostgreSQL work as extra connection attributes: a source endpoint
    built from them is created active and keeps the attribute string as sent until it is deleted.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DescribeEndpointSettings.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Source.PostgreSQL.html
    """
    dms = ctx.client("dms")
    settings = _advertised(dms, "postgres")
    heartbeat = settings.get("HeartbeatEnable")
    assert heartbeat is not None and heartbeat["Type"] == "boolean", (
        f"PostgreSQL should advertise a boolean HeartbeatEnable setting, got {heartbeat!r}"
    )
    assert heartbeat.get("Applicability") == "SOURCE_ONLY", (
        f"HeartbeatEnable should apply to sources only, got {heartbeat!r}"
    )
    plugin = settings.get("PluginName")
    assert plugin is not None and plugin["Type"] == "enum", (
        f"PostgreSQL should advertise an enum PluginName setting, got {plugin!r}"
    )
    assert "pglogical" in plugin.get("EnumValues", []), (
        f"PluginName should offer pglogical, got {plugin.get('EnumValues')!r}"
    )

    attributes = f"{_attribute('HeartbeatEnable')}=true;{_attribute('PluginName')}=pglogical"
    name = ctx.unique_name("sim2real-behav-dms-attr-")
    created = dms.create_endpoint(
        EndpointIdentifier=name,
        EndpointType="source",
        EngineName="postgres",
        ServerName="replica-source.example.com",
        Port=5432,
        DatabaseName="orders",
        Username="db_user",
        Password="not-a-real-password-2",
        ExtraConnectionAttributes=attributes,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Endpoint"]
    arn = created["EndpointArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: _delete_and_wait(ctx, dms, a), "ResourceNotFoundFault")
    )
    shape = rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:endpoint:[0-9A-Z]{{26}}"
    assert re.fullmatch(shape, arn), f"expected an endpoint ARN of shape {shape}, got {arn!r}"
    assert created["ExtraConnectionAttributes"] == attributes, (
        f"the create echoed attributes {created['ExtraConnectionAttributes']!r}, sent {attributes!r}"
    )

    listed = _lookup(dms, arn)
    assert isinstance(listed, list) and len(listed) == 1, f"reading the endpoint gave {listed!r}"
    got = listed[0]
    summary = (got["EndpointIdentifier"], got["EndpointType"], got["EngineName"], got["Status"])
    assert summary == (name, "SOURCE", "postgres", "active"), (
        f"the endpoint read back as {summary!r}"
    )
    assert got["ExtraConnectionAttributes"] == attributes, (
        f"the stored attributes were {got['ExtraConnectionAttributes']!r}, sent {attributes!r}"
    )

    gone = _delete_and_wait(ctx, dms, arn)
    assert gone == ("ResourceNotFoundFault", _NOT_FOUND), (
        f"reading the deleted endpoint gave {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
