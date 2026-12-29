"""keyspaces-resource-id-without-the-table-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keyspaces-resource-id-without-the-table-type-rejected"
GROUP = "scalable-targets"
SERVICES = ["application-autoscaling"]

_NAMESPACE = "cassandra"
_READ_UNITS = "cassandra:table:ReadCapacityUnits"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the registration was accepted, expected a refusal: {answer!r}")


def _drop_target(aas, resource_id):
    """Deregister ``resource_id`` if a registration slipped through; not-found means none did."""
    try:
        aas.deregister_scalable_target(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id, ScalableDimension=_READ_UNITS)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise


def _registered(aas, resource_id):
    """ResourceIds of the Keyspaces read-capacity targets registered under ``resource_id``."""
    found = []
    for page in aas.get_paginator("describe_scalable_targets").paginate(
            ServiceNamespace=_NAMESPACE, ResourceIds=[resource_id],
            ScalableDimension=_READ_UNITS):
        found.extend(t["ResourceId"] for t in page["ScalableTargets"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Keyspaces ResourceId is keyspace/<keyspace>/table/<table>: without the table segment,
    or in the DynamoDB form, it is refused as unsupported and registers nothing, while the
    well-formed id passes the format and is refused only because its keyspace does not exist.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_RegisterScalableTarget.html
    """
    aas = ctx.client("application-autoscaling")
    keyspace = ctx.unique_name("sim2real_ks_").replace("-", "_")
    table = ctx.unique_name("sim2real_tbl_").replace("-", "_")
    well_formed = f"keyspace/{keyspace}/table/{table}"
    no_table_type = f"keyspace/{keyspace}/{table}"
    dynamodb_form = f"table/{table}"
    for rid in (well_formed, no_table_type, dynamodb_form):
        ctx.on_cleanup(lambda rid=rid: _drop_target(aas, rid))

    def register(resource_id):
        return aas.register_scalable_target(
            ServiceNamespace=_NAMESPACE, ResourceId=resource_id,
            ScalableDimension=_READ_UNITS, MinCapacity=1, MaxCapacity=2)

    unsupported = ("ValidationException",
                   "Unsupported service namespace, resource type or scalable dimension")
    for malformed in (no_table_type, dynamodb_form):
        got = _refusal(lambda rid=malformed: register(rid))
        assert got == unsupported, (
            f"registering the malformed Keyspaces id {malformed!r} answered {got!r}, "
            f"expected {unsupported!r}")

    # The legal neighbour gets past the format and is refused only for its missing keyspace.
    got = _refusal(lambda: register(well_formed))
    missing = ("ValidationException",
               f"Validation failed for resource: {well_formed}, scalable dimension: "
               f"{_READ_UNITS}. Reason: Table {table} does not exist in keyspace {keyspace}")
    assert got == missing, (
        f"registering the well-formed id answered {got!r}, expected {missing!r}")

    for rid in (well_formed, no_table_type, dynamodb_form):
        listed = _registered(aas, rid)
        assert listed == [], f"a refused registration left targets {listed!r} for {rid!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
