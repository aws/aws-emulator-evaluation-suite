"""approved-record-served-only-through-its-own-registry."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "approved-record-served-only-through-its-own-registry"
GROUP = "discovery"
SERVICES = ["agent-registry"]

_GONE = "ResourceNotFoundException"
_REGISTRY_ARN = (r"arn:aws(-[^:]+)?:agent-registry:([a-z0-9-]+):([0-9]{12})"
                 r":registry/([a-zA-Z0-9]{12,16})")
_RECORD_SUFFIX = r"/record/([a-zA-Z0-9]{12})"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, ready, cap_s: float, label: str):
    """Re-read until ready(value) holds; the cap shrinks to what the run has left."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    stop = time.monotonic() + limit
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: not reached in {limit:.0f}s, last read {value!r}")
        time.sleep(2)


def _registry_status(value) -> bool:
    assert "FAILED" not in value["status"], f"registry went to {value['status']!r}"
    return value["status"] == "READY"


def _drop_record(ctx, arc, registry_id: str, record_id: str) -> None:
    """Delete the record and wait until it no longer reads, so its registry can go next."""
    arc.delete_registry_record(registryId=registry_id, recordId=record_id)

    def gone() -> bool:
        try:
            arc.get_registry_record(registryId=registry_id, recordId=record_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return True
            raise
        return False

    _wait_for(ctx, gone, bool, 120.0, "record deleted")


def _arn_parts(ctx, arn: str, pattern: str, label: str) -> re.Match:
    """Match an ARN in full and require it to name this run's region and account."""
    found = re.fullmatch(pattern, arn)
    assert found, f"{label} ARN of {len(arn)} characters does not match {pattern!r}"
    assert found.group(2) == ctx.region, f"{label} ARN names region {found.group(2)!r}"
    assert found.group(3) == ctx.account, f"{label} ARN names an account other than the caller"
    return found


def _new_registry(ctx, arc) -> str:
    arn = arc.create_registry(name=ctx.unique_name("sim2real-behav-arown-"))["registryArn"]
    registry_id = arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda r=registry_id: arc.delete_registry(registryId=r), _GONE))
    _arn_parts(ctx, arn, _REGISTRY_ARN, "registry")
    _wait_for(ctx, lambda: arc.get_registry(registryId=registry_id), _registry_status, 240.0,
              "registry READY")
    return registry_id


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An approved record is served by batch get, list and search only through the registry that
    holds it; naming a second registry of the same account reports it RESOURCE_NOT_FOUND.
    """
    arc = ctx.client("agent-registry-control")
    ar = ctx.client("agent-registry")
    home = _new_registry(ctx, arc)
    other = _new_registry(ctx, arc)

    name = ctx.unique_name("sim2real-behav-arownrec-")
    created = arc.create_registry_record(
        registryId=home, name=name, recordType="CUSTOM",
        description="Freight manifest lookup service for harbour operations",
        descriptors={"custom": {"data": '{"kind": "freight-manifest"}'}},
    )
    record_id = created["recordArn"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_record(ctx, arc, home, record_id), _GONE))
    parts = _arn_parts(ctx, created["recordArn"], _REGISTRY_ARN + _RECORD_SUFFIX, "record")
    assert parts.group(4) == home, "record ARN names a registry other than the one holding it"
    _wait_for(ctx, lambda: arc.get_registry_record(registryId=home, recordId=record_id),
              lambda v: v["status"] == "DRAFT", 120.0, "record DRAFT")
    arc.submit_registry_record_for_approval(registryId=home, recordId=record_id)
    arc.update_registry_record_status(registryId=home, recordId=record_id, status="APPROVED",
                                      statusReason="published for discovery")

    def batch(registry_id: str) -> dict:
        return ar.batch_get_discoverable_registry_record(
            entries=[{"registryId": registry_id, "recordIds": [record_id]}])

    served = _wait_for(ctx, lambda: batch(home), lambda v: v["registryRecords"], 180.0,
                       "approved record served by its registry")
    assert [r["recordId"] for r in served["registryRecords"]] == [record_id], (
        f"home registry served {[r['recordId'] for r in served['registryRecords']]!r}")
    assert served["registryRecords"][0]["name"] == name, (
        f"home registry served name {served['registryRecords'][0]['name']!r}, expected {name!r}")
    assert served["errors"] == [], f"home registry reported errors {served['errors']!r}"

    found = _wait_for(
        ctx,
        lambda: ar.search_discoverable_registry_records(
            registryIds=[home], searchQuery="freight manifest", searchType="KEYWORD"),
        lambda v: any(r["recordId"] == record_id for r in v["registryRecords"]),
        180.0, "approved record found by search in its registry")
    assert [r["recordId"] for r in found["registryRecords"]] == [record_id], (
        f"home search returned {[r['recordId'] for r in found['registryRecords']]!r}")

    home_list = _wait_for(
        ctx, lambda: ar.list_discoverable_registry_records(registryId=home),
        lambda v: any(r["recordId"] == record_id for r in v["registryRecords"]),
        180.0, "approved record listed by its registry")
    assert [r["recordId"] for r in home_list["registryRecords"]] == [record_id], (
        f"home registry listed {[r['recordId'] for r in home_list['registryRecords']]!r}")

    crossed = batch(other)
    assert crossed["registryRecords"] == [], (
        f"second registry served {[r['recordId'] for r in crossed['registryRecords']]!r}")
    expected = [{"registryId": other, "recordId": record_id, "errorCode": "RESOURCE_NOT_FOUND"}]
    assert crossed["errors"] == expected, (
        f"second registry reported {crossed['errors']!r}, expected {expected!r}")

    listed = ar.list_discoverable_registry_records(registryId=other)
    assert listed["registryRecords"] == [], (
        f"second registry listed {[r['recordId'] for r in listed['registryRecords']]!r}")
    searched = ar.search_discoverable_registry_records(
        registryIds=[other], searchQuery="freight manifest", searchType="KEYWORD")
    assert searched["registryRecords"] == [], (
        f"second registry search returned {[r['recordId'] for r in searched['registryRecords']]!r}")

    again = batch(home)
    assert [r["recordId"] for r in again["registryRecords"]] == [record_id], (
        f"home registry stopped serving the record: {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
