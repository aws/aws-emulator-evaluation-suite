"""list-schema-versions-items-agree-with-get-schema-version."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schema-versions-items-agree-with-get-schema-version"
GROUP = "schema-registry"
SERVICES = ["glue"]

_EXACT = ("SchemaArn", "SchemaVersionId", "Status", "VersionNumber")


def _avro(*fields: str) -> str:
    return json.dumps({
        "type": "record",
        "name": "Shipment",
        "fields": [{"name": f, "type": "string"} for f in fields],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(ctx, glue, version_id: str) -> dict:
    """GetSchemaVersion once the version has left PENDING, bounded by the remaining time."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(120.0, left - 30.0))
    while True:
        got = glue.get_schema_version(SchemaVersionId=version_id)
        if got["Status"] != "PENDING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"schema version stayed PENDING; last read {got!r}")
        time.sleep(1.0)


def _instant(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def _listed(glue, schema_arn: str) -> list:
    items: list = []
    kwargs = {"SchemaId": {"SchemaArn": schema_arn}}
    while True:
        page = glue.list_schema_versions(**kwargs)
        items.extend(page["Schemas"])
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every ListSchemaVersions item carries the ARN, version id, number and status GetSchemaVersion
    returns for that version, and a creation time within a second of its own, for each version.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListSchemaVersions.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-svrel-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))

    schema = ctx.unique_name("sim2real-svrel-sch-")
    created = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="NONE", SchemaDefinition=_avro("orderId"), Tags={"sim2real": CHECK},
    )
    schema_arn = created["SchemaArn"]
    ctx.on_cleanup(_teardown(lambda: glue.delete_schema(SchemaId={"SchemaArn": schema_arn}),
                             "EntityNotFoundException"))

    second = glue.register_schema_version(
        SchemaId={"SchemaArn": schema_arn}, SchemaDefinition=_avro("orderId", "carrier"))
    third = glue.register_schema_version(
        SchemaId={"SchemaArn": schema_arn}, SchemaDefinition=_avro("orderId", "carrier", "eta"))
    ids = [created["SchemaVersionId"], second["SchemaVersionId"], third["SchemaVersionId"]]
    assert len(set(ids)) == 3, f"three registrations returned version ids {ids!r}, expected three distinct"

    direct = {vid: _settled(ctx, glue, vid) for vid in ids}
    for vid, got in direct.items():
        assert got["Status"] == "AVAILABLE", f"version {got['VersionNumber']!r} settled as {got['Status']!r}"
    assert sorted(g["VersionNumber"] for g in direct.values()) == [1, 2, 3], (
        f"GetSchemaVersion numbers were {sorted(g['VersionNumber'] for g in direct.values())!r}, expected [1, 2, 3]"
    )

    items = _listed(glue, schema_arn)
    by_id = {item["SchemaVersionId"]: item for item in items}
    assert len(items) == 3 and set(by_id) == set(ids), (
        f"ListSchemaVersions returned {len(items)} item(s) with ids {sorted(by_id)!r}; expected the 3 registered"
    )
    for vid in ids:
        item, got = by_id[vid], direct[vid]
        differ = {k: (item.get(k), got.get(k)) for k in _EXACT if item.get(k) != got.get(k)}
        assert not differ, (
            f"version {got['VersionNumber']!r}: list item vs GetSchemaVersion differ (list, get) {differ!r}"
        )
        # The two reads render the one creation instant to the millisecond, and may round it apart.
        apart = abs((_instant(item["CreatedTime"]) - _instant(got["CreatedTime"])).total_seconds())
        assert apart <= 1.0, (
            f"version {got['VersionNumber']!r}: list CreatedTime {item['CreatedTime']!r} and "
            f"GetSchemaVersion CreatedTime {got['CreatedTime']!r} are {apart}s apart"
        )
        assert item["SchemaArn"] == schema_arn, f"list item SchemaArn {item['SchemaArn']!r} is not the schema's ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
