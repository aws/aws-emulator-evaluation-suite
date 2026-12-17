"""registry-list-item-agrees-with-get-registry."""
from __future__ import annotations

import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registry-list-item-agrees-with-get-registry"
GROUP = "schema-registry"
SERVICES = ["glue"]

_EXACT = ("Description", "RegistryArn", "RegistryName", "Status")
_STAMPS = ("CreatedTime", "UpdatedTime")
# The two reads render one instant independently and can differ in the last millisecond.
_STAMP_SLACK_S = 5.0


def _drop_registry(glue, name: str) -> None:
    """Delete the registry and wait until a read reports it gone; other failures raise."""
    try:
        glue.delete_registry(RegistryId={"RegistryName": name})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            glue.get_registry(RegistryId={"RegistryName": name})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"registry {name!r} still readable 60 s after DeleteRegistry")
        time.sleep(2)


def _instant(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def _listed(glue, name: str) -> list[dict]:
    """Every ListRegistries item named ``name``, across all pages."""
    found = []
    for page in glue.get_paginator("list_registries").paginate():
        found.extend(r for r in page["Registries"] if r["RegistryName"] == name)
    return found


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a registry is created and its description updated, its ListRegistries item and
    GetRegistry agree on Description, RegistryArn, RegistryName and Status, and on CreatedTime and
    UpdatedTime to within a few seconds.
    """
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real-reg-agree-")
    first, second = "registry as first described", "registry after its description changed"

    glue.create_registry(RegistryName=name, Description=first, Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda n=name: _drop_registry(glue, n))

    updated = glue.update_registry(RegistryId={"RegistryName": name}, Description=second)
    assert updated["RegistryName"] == name, f"UpdateRegistry named {updated['RegistryName']!r}, not {name!r}"

    deadline = time.monotonic() + 60
    while True:
        items = _listed(glue, name)
        if len(items) == 1 and items[0].get("Description") == second:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRegistries never showed one item with the new description: {items!r}")
        time.sleep(2)
    item = items[0]
    got = glue.get_registry(RegistryId={"RegistryName": name})

    expected_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:registry/{name}"
    assert got["RegistryArn"] == expected_arn, (
        f"GetRegistry RegistryArn is not the registry ARN of {name!r} in {ctx.region}"
    )
    assert got["Description"] == second, f"GetRegistry Description is {got['Description']!r}, expected {second!r}"
    assert got["Status"] == "AVAILABLE", f"GetRegistry Status is {got['Status']!r}, expected 'AVAILABLE'"
    for field in _EXACT + _STAMPS:
        assert field in got, f"GetRegistry omitted {field}; it returned keys {sorted(got)!r}"
        assert field in item, f"the ListRegistries item omitted {field}; it carried keys {sorted(item)!r}"
    assert item["RegistryArn"] == got["RegistryArn"], "the ListRegistries item's RegistryArn is not GetRegistry's"
    for field in ("Description", "RegistryName", "Status"):
        assert item[field] == got[field], (
            f"{field} differs: ListRegistries item has {item[field]!r}, GetRegistry has {got[field]!r}"
        )
    for field in _STAMPS:
        apart = abs((_instant(item[field]) - _instant(got[field])).total_seconds())
        assert apart <= _STAMP_SLACK_S, (
            f"{field} differs by {apart} s: ListRegistries item has {item[field]!r}, GetRegistry has {got[field]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
