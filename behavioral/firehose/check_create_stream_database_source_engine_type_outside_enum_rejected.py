"""create-stream-database-source-engine-type-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stream-database-source-engine-type-outside-enum-rejected"
GROUP = "database-source"
SERVICES = ["firehose"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _source(ctx, engine: str, port: int) -> dict:
    """A database source block; only the engine type and its port vary between calls."""
    return {
        "Type": engine,
        "Endpoint": "db.example.com",
        "Port": port,
        "Databases": {"Include": ["shop"]},
        "Tables": {"Include": ["shop.orders"]},
        "SnapshotWatermarkTable": "shop.watermark",
        "DatabaseSourceAuthenticationConfiguration": {
            "SecretsManagerConfiguration": {
                "SecretARN": (
                    f"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:sim2real-db"
                ),
                "Enabled": True,
            }
        },
        "DatabaseSourceVPCConfiguration": {
            "VpcEndpointServiceName": f"com.amazonaws.vpce.{ctx.region}.vpce-svc-0123456789abcdef0"
        },
    }


def _listed(fh, name: str) -> bool:
    """Whether ListDeliveryStreams, followed to its last page, names ``name``."""
    start = None
    while True:
        args = {"ExclusiveStartDeliveryStreamName": start} if start else {}
        page = fh.list_delivery_streams(**args)
        names = page["DeliveryStreamNames"]
        if name in names:
            return True
        if not page["HasMoreDeliveryStreams"] or not names:
            return False
        start = names[-1]


def _delete_if_created(fh, name: str) -> None:
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A database-sourced stream whose engine Type is neither MySQL nor PostgreSQL is refused at
    the Type member, while each documented engine passes that member and no stream is created.
    """
    fh = ctx.client("firehose")
    name = ctx.unique_name("sim2real-fhdbtype-")
    ctx.on_cleanup(lambda: _delete_if_created(fh, name))

    # No destination block: every request below is refused, so none can create a stream.
    code, message = _refusal(lambda: fh.create_delivery_stream(
        DeliveryStreamName=name, DeliveryStreamType="DatabaseAsSource",
        DatabaseSourceConfiguration=_source(ctx, "Oracle", 1521),
    ))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value at 'databaseSourceConfiguration.type' "
        "failed to satisfy constraint: Member must satisfy enum value set: [MySQL, PostgreSQL]",
    ), f"engine type Oracle answered {(code, message)!r}"

    neighbours = {}
    for engine, port in (("MySQL", 3306), ("PostgreSQL", 5432)):
        neighbours[engine] = _refusal(lambda e=engine, p=port: fh.create_delivery_stream(
            DeliveryStreamName=name, DeliveryStreamType="DatabaseAsSource",
            DatabaseSourceConfiguration=_source(ctx, e, p),
        ))
    # Each documented engine passes the Type member and reaches the next refusal: no destination.
    past_type = (
        "InvalidArgumentException",
        "IcebergDestinationConfiguration must be specified for Database as Source.",
    )
    assert neighbours == {"MySQL": past_type, "PostgreSQL": past_type}, (
        f"documented engines were answered {neighbours!r}, expected each to reach {past_type!r}"
    )

    assert not _listed(fh, name), f"a refused create left stream {name} in ListDeliveryStreams"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
