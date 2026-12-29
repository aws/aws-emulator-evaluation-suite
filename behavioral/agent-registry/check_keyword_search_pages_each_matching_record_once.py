"""keyword-search-pages-each-matching-record-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "keyword-search-pages-each-matching-record-once"
GROUP = "discovery"
SERVICES = ["agent-registry"]

_GONE = "ResourceNotFoundException"
_MAX_PAGES = 8
_REGISTRY_ARN = (r"arn:aws(-[^:]+)?:agent-registry:([a-z0-9-]+):([0-9]{12})"
                 r":registry/([a-zA-Z0-9]{12,16})")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, ready, cap_s: float, label: str):
    """Read until ready(value); the wait never outlasts the run's remaining time."""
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


def _remove(ctx, arc, registry_id: str, record_id: str) -> None:
    """Delete one record and wait for its read to answer not-found."""
    arc.delete_registry_record(registryId=registry_id, recordId=record_id)

    def absent() -> bool:
        try:
            arc.get_registry_record(registryId=registry_id, recordId=record_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return True
            raise
        return False

    _until(ctx, absent, bool, 120.0, "record deleted")


def _captured(ctx, arn: str, pattern: str, label: str) -> re.Match:
    """Require the whole ARN to match and to carry this run's region and account."""
    m = re.fullmatch(pattern, arn)
    assert m, f"{label} ARN of {len(arn)} characters is not of the form {pattern!r}"
    assert m.group(2) == ctx.region, f"{label} ARN carries region {m.group(2)!r}"
    assert m.group(3) == ctx.account, f"{label} ARN carries an account other than the caller"
    return m


def _publish(ctx, arc, registry_id: str, name: str, description: str) -> str:
    """Create a CUSTOM record, take it through approval, and return its id."""
    arn = arc.create_registry_record(
        registryId=registry_id, name=name, recordType="CUSTOM", description=description,
        descriptors={"custom": {"data": '{"tier": "catalog"}'}},
    )["recordArn"]
    record_id = arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _remove(ctx, arc, registry_id, record_id), _GONE))
    m = _captured(ctx, arn, _REGISTRY_ARN + r"/record/([a-zA-Z0-9]{12})", f"record {name}")
    assert m.group(4) == registry_id, f"record {name} ARN carries another registry id"
    _until(ctx, lambda: arc.get_registry_record(registryId=registry_id, recordId=record_id),
           lambda v: v["status"] == "DRAFT", 120.0, f"record {name} DRAFT")
    arc.submit_registry_record_for_approval(registryId=registry_id, recordId=record_id)
    arc.update_registry_record_status(registryId=registry_id, recordId=record_id,
                                      status="APPROVED", statusReason="catalog entry")
    return record_id


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A KEYWORD search paged one result at a time returns every approved record holding the term
    exactly once, ends without a nextToken, and never returns an approved record without the term.
    """
    arc = ctx.client("agent-registry-control")
    ar = ctx.client("agent-registry")
    arn = arc.create_registry(name=ctx.unique_name("sim2real-behav-arpage-"))["registryArn"]
    registry_id = arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: arc.delete_registry(registryId=registry_id), _GONE))
    _captured(ctx, arn, _REGISTRY_ARN, "registry")

    def ready(value) -> bool:
        assert "FAILED" not in value["status"], f"registry went to {value['status']!r}"
        return value["status"] == "READY"

    _until(ctx, lambda: arc.get_registry(registryId=registry_id), ready, 240.0, "registry READY")

    term = "tidewater"
    matching = {}
    for label in ("ledger", "invoice", "payroll"):
        name = ctx.unique_name(f"sim2real-behav-arpage-{label}-")
        matching[_publish(ctx, arc, registry_id, name,
                          f"The {term} {label} connector for finance teams")] = name
    unrelated = _publish(ctx, arc, registry_id, ctx.unique_name("sim2real-behav-arpage-other-"),
                         "Satellite telemetry relay for weather stations")

    def search(**extra) -> dict:
        return ar.search_discoverable_registry_records(
            registryIds=[registry_id], searchQuery=term, searchType="KEYWORD", **extra)

    whole = _until(ctx, lambda: search(maxResults=10),
                   lambda v: set(matching) <= {r["recordId"] for r in v["registryRecords"]},
                   240.0, "every matching record searchable")
    whole_ids = {r["recordId"] for r in whole["registryRecords"]}
    assert whole_ids == set(matching), (
        f"one-page search returned {sorted(whole_ids)!r}, expected {sorted(matching)!r}")

    seen, token, pages = [], None, 0
    while pages < _MAX_PAGES:
        page = search(maxResults=1, **({"nextToken": token} if token else {}))
        pages += 1
        assert len(page["registryRecords"]) <= 1, (
            f"page {pages} held {len(page['registryRecords'])} records with maxResults=1")
        seen += [r["recordId"] for r in page["registryRecords"]]
        assert page["searchType"] == "KEYWORD", f"page {pages} ran {page['searchType']!r}"
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"still paging after {pages} pages; records so far {seen!r}"
    assert sorted(seen) == sorted(matching), (
        f"paged search returned {seen!r}, expected each of {sorted(matching)!r} once")
    assert unrelated not in seen, "a record without the term was returned by the keyword search"
    names = {r["recordId"]: r["name"] for r in whole["registryRecords"]}
    assert names == matching, f"served names {names!r}, expected {matching!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
