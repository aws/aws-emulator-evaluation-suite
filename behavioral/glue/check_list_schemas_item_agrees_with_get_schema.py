"""list-schemas-item-agrees-with-get-schema."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-item-agrees-with-get-schema"
GROUP = "schema"
SERVICES = ["glue"]

_EXACT = ("Description", "RegistryName", "SchemaArn", "SchemaName", "SchemaStatus")
# The two reads can stamp the same instant a millisecond apart, so times agree within 5 s.
_TIMES = ("CreatedTime", "UpdatedTime")


def _instant(stamp: str) -> datetime.datetime:
    """An ISO-8601 schema timestamp such as 2024-01-02T03:04:05.678Z as a datetime."""
    return datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def _differences(item: dict, got: dict) -> dict:
    """Members where a list item and GetSchema disagree: exact, or more than 5 s for times."""
    diff = {k: (item.get(k), got.get(k)) for k in _EXACT if item.get(k) != got.get(k)}
    for k in _TIMES:
        if k not in item or k not in got:
            diff[k] = (item.get(k), got.get(k))
        elif abs((_instant(item[k]) - _instant(got[k])).total_seconds()) > 5:
            diff[k] = (item[k], got[k])
    return diff


def _drop(fn, *gone: str):
    """Cleanup that runs ``fn`` and tolerates only the resource's own not-found codes."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _listed(glue, registry: str) -> dict:
    """Every ListSchemas item in ``registry``, one item per page, keyed by schema name."""
    items: dict = {}
    for page in glue.get_paginator("list_schemas").paginate(
        RegistryId={"RegistryName": registry}, PaginationConfig={"PageSize": 1}
    ):
        for item in page["Schemas"]:
            assert item["SchemaName"] not in items, f"{item['SchemaName']!r} listed twice"
            items[item["SchemaName"]] = item
    return items


def _agreeing(glue, registry: str, names: list, want_desc: dict, budget_s: float = 60.0):
    """Poll until each named schema's list item and GetSchema agree and carry ``want_desc``."""
    deadline = time.monotonic() + budget_s
    while True:
        items = _listed(glue, registry)
        gets = {n: glue.get_schema(SchemaId={"RegistryName": registry, "SchemaName": n})
                for n in names}
        diff = {n: _differences(items.get(n, {}), gets[n]) for n in names}
        settled = all(gets[n]["Description"] == want_desc[n] for n in names)
        if settled and not any(diff.values()):
            return items, gets
        if time.monotonic() > deadline:
            raise AssertionError(f"list and get still disagree after {budget_s}s: {diff!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListSchemas item carries GetSchema's name, ARN, description and status, and its
    timestamps within 5 s; both follow an UpdateSchema, which advances only its UpdatedTime.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListSchemas.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-lsag-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                         "EntityNotFoundException"))

    definition = json.dumps({"type": "record", "name": "Invoice", "namespace": "com.example.billing",
                             "fields": [{"name": "total", "type": "double"}]})
    names = [ctx.unique_name("sim2real-lsag-a-"), ctx.unique_name("sim2real-lsag-b-")]
    desc = {names[0]: "invoices issued to retail accounts", names[1]: "invoices awaiting audit"}
    for name in names:
        glue.create_schema(
            RegistryId={"RegistryName": registry}, SchemaName=name, DataFormat="AVRO",
            Compatibility="BACKWARD", Description=desc[name], SchemaDefinition=definition,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_drop(
            lambda n=name: glue.delete_schema(SchemaId={"RegistryName": registry, "SchemaName": n}),
            "EntityNotFoundException",
        ))

    items, gets = _agreeing(glue, registry, names, desc)
    assert set(items) == set(names), f"registry lists {sorted(items)!r}, expected {sorted(names)!r}"
    for name in names:
        item = items[name]
        assert (item["RegistryName"], item["SchemaStatus"]) == (registry, "AVAILABLE"), (
            f"{name!r} listed with registry/status {(item['RegistryName'], item['SchemaStatus'])!r}"
        )
        arn_tail = f":glue:{ctx.region}:{ctx.account}:schema/{registry}/{name}"
        arn = item["SchemaArn"]
        assert arn.startswith("arn:aws") and arn.endswith(arn_tail), (
            f"{name!r} listed with an ARN of shape {arn.split(':')[2:3]!r}, length {len(arn)}"
        )

    before = {n: (gets[n]["CreatedTime"], gets[n]["UpdatedTime"]) for n in names}
    desc[names[1]] = "invoices cleared by audit"
    glue.update_schema(SchemaId={"RegistryName": registry, "SchemaName": names[1]},
                       Description=desc[names[1]])
    items, gets = _agreeing(glue, registry, names, desc)
    assert items[names[1]]["Description"] == "invoices cleared by audit", (
        f"listed description after update is {items[names[1]]['Description']!r}"
    )
    assert items[names[0]]["Description"] == "invoices issued to retail accounts", (
        f"untouched schema's listed description became {items[names[0]]['Description']!r}"
    )
    created, updated = before[names[1]]
    assert _instant(gets[names[1]]["UpdatedTime"]) > _instant(updated), (
        f"the updated schema's UpdatedTime went from {updated!r} to "
        f"{gets[names[1]]['UpdatedTime']!r}, expected it to advance"
    )
    assert gets[names[1]]["CreatedTime"] == created, (
        f"the updated schema's CreatedTime changed to {gets[names[1]]['CreatedTime']!r}"
    )
    kept = (gets[names[0]]["CreatedTime"], gets[names[0]]["UpdatedTime"])
    assert kept == before[names[0]], (
        f"the untouched schema's timestamps went from {before[names[0]]!r} to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
