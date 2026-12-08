"""endpoint-rejects-connection-attribute-the-engine-does-not-advertise."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-rejects-connection-attribute-the-engine-does-not-advertise"
GROUP = "endpoint-settings"
SERVICES = ["dms"]

_UNADVERTISED = "retryOnSchemaDrift"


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


def _setting_names(dms, engine: str) -> set[str]:
    """Lower-cased names of every endpoint setting DMS advertises for ``engine``."""
    names: set[str] = set()
    marker = None
    while True:
        kwargs = {"EngineName": engine, "MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        page = dms.describe_endpoint_settings(**kwargs)
        names.update(s["Name"].lower() for s in page["EndpointSettings"])
        marker = page.get("Marker")
        if not marker:
            return names


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PostgreSQL endpoint whose extra connection attributes name a setting DMS does not
    advertise for the engine is refused and not created; an advertised name is accepted.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_CreateEndpoint.html
    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Source.PostgreSQL.html
    """
    dms = ctx.client("dms")
    names = _setting_names(dms, "postgres")
    assert _UNADVERTISED.lower() not in names, (
        f"{_UNADVERTISED!r} is advertised for PostgreSQL, so it cannot stand for an unknown name"
    )
    assert "captureddls" in names, f"CaptureDdls should be advertised, got {sorted(names)!r}"

    name = ctx.unique_name("sim2real-behav-dms-badattr-")
    params = {
        "EndpointIdentifier": name,
        "EndpointType": "source",
        "EngineName": "postgres",
        "ServerName": "ledger-source.example.com",
        "Port": 5432,
        "DatabaseName": "ledger",
        "Username": "db_user",
        "Password": "not-a-real-password-3",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    ctx.on_cleanup(lambda: _drop_by_identifier(dms, name))
    refused = _refusal(
        lambda: dms.create_endpoint(ExtraConnectionAttributes=f"{_UNADVERTISED}=true", **params)
    )
    expected = (
        "InvalidParameterValueException",
        f"Unsupported value '{_UNADVERTISED}' for extra connection attributes",
    )
    assert refused == expected, f"the unadvertised attribute gave {refused!r}, expected {expected!r}"

    absent = _refusal(
        lambda: dms.describe_endpoints(Filters=[{"Name": "endpoint-id", "Values": [name]}])
    )
    assert absent == ("ResourceNotFoundFault", "No Endpoints found matching provided filters"), (
        f"after the refused create the identifier read back as {absent!r}"
    )

    created = dms.create_endpoint(ExtraConnectionAttributes="captureDdls=false", **params)[
        "Endpoint"
    ]
    arn = created["EndpointArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: dms.delete_endpoint(EndpointArn=a), "ResourceNotFoundFault")
    )
    shape = rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:endpoint:[0-9A-Z]{{26}}"
    assert re.fullmatch(shape, arn), f"expected an endpoint ARN of shape {shape}, got {arn!r}"
    listed = dms.describe_endpoints(Filters=[{"Name": "endpoint-id", "Values": [name]}])[
        "Endpoints"
    ]
    stored = [(e["EndpointArn"] == arn, e["ExtraConnectionAttributes"]) for e in listed]
    assert stored == [(True, "captureDdls=false")], (
        f"the endpoint with an advertised attribute read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
