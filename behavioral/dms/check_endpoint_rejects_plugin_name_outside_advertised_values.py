"""endpoint-rejects-plugin-name-outside-advertised-values."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-rejects-plugin-name-outside-advertised-values"
GROUP = "endpoint-settings"
SERVICES = ["dms"]

_OUTSIDE = "wal2json"
_INSIDE = "test-decoding"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_by_identifier(dms, identifier: str) -> None:
    """Delete any endpoint holding ``identifier`` that is not already being deleted."""
    try:
        found = dms.describe_endpoints(
            Filters=[{"Name": "endpoint-id", "Values": [identifier]}]
        )["Endpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
            return
        raise
    for endpoint in found:
        if endpoint["Status"] != "deleting":
            dms.delete_endpoint(EndpointArn=endpoint["EndpointArn"])


def _plugin_values(dms) -> list[str]:
    """The PluginName values DMS advertises for PostgreSQL, read across every page."""
    marker = None
    values: list[str] = []
    while True:
        kwargs = {"EngineName": "postgres", "MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        page = dms.describe_endpoint_settings(**kwargs)
        for setting in page["EndpointSettings"]:
            if setting["Name"] == "PluginName":
                values.extend(setting.get("EnumValues", []))
        marker = page.get("Marker")
        if not marker:
            return values


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PostgreSQL source endpoint whose PostgreSQLSettings PluginName is not one of the values DMS
    advertises is refused and not created; an advertised value is accepted and read back.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_PostgreSQLSettings.html
    """
    dms = ctx.client("dms")
    offered = _plugin_values(dms)
    assert _INSIDE in offered and _OUTSIDE not in offered, (
        f"PluginName should offer {_INSIDE!r} and not {_OUTSIDE!r}, got {offered!r}"
    )

    name = ctx.unique_name("sim2real-behav-dms-plugin-")

    def create(plugin: str):
        return dms.create_endpoint(
            EndpointIdentifier=name,
            EndpointType="source",
            EngineName="postgres",
            ServerName="catalog-source.example.com",
            Port=5432,
            DatabaseName="catalog",
            Username="db_user",
            Password="not-a-real-password-4",
            PostgreSQLSettings={"PluginName": plugin},
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _drop_by_identifier(dms, name))
    refused = _refusal(lambda: create(_OUTSIDE))
    expected = (
        "InvalidParameterValueException",
        "Invalid value provided for PostgreSQLSettings source field pluginName",
    )
    assert refused == expected, f"PluginName {_OUTSIDE!r} gave {refused!r}, expected {expected!r}"
    absent = _refusal(
        lambda: dms.describe_endpoints(Filters=[{"Name": "endpoint-id", "Values": [name]}])
    )
    assert absent == ("ResourceNotFoundFault", "No Endpoints found matching provided filters"), (
        f"after the refused create the identifier read back as {absent!r}"
    )

    arn = create(_INSIDE)["Endpoint"]["EndpointArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: dms.delete_endpoint(EndpointArn=a), "ResourceNotFoundFault")
    )
    shape = rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:endpoint:[0-9A-Z]{{26}}"
    assert re.fullmatch(shape, arn), f"expected an endpoint ARN of shape {shape}, got {arn!r}"
    listed = dms.describe_endpoints(Filters=[{"Name": "endpoint-arn", "Values": [arn]}])[
        "Endpoints"
    ]
    plugins = [e.get("PostgreSQLSettings", {}).get("PluginName") for e in listed]
    assert plugins == [_INSIDE], f"the accepted endpoint read back PluginName {plugins!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
