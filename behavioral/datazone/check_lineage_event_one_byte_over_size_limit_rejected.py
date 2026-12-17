"""lineage-event-one-byte-over-size-limit-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-event-one-byte-over-size-limit-rejected"
GROUP = "data-lineage"
SERVICES = ["datazone"]

_EVENT_LIMIT = 300000
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_EVENT_ID = re.compile(r"[a-z0-9]{14}")
_SERVICE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}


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


def _refused(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _listed_domain_ids(dz) -> set:
    return {d["id"] for page in dz.get_paginator("list_domains").paginate() for d in page["items"]}


def _delete_domain(dz, domain_id: str) -> None:
    """Delete the domain and wait until ListDomains stops reporting it, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + 300
    while domain_id in _listed_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError("the deleted domain was still listed after 300 s")
        time.sleep(2)


def _available_domain(ctx) -> str:
    """A domain of this check's own, AVAILABLE, with an execution role it also owns."""
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    role = ctx.unique_name("sim2real-dzsize-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_SERVICE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-dzsize-")
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # DataZone cannot assume a role IAM has not finished propagating
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" and err.get(
                "Message", "").startswith("Unable to assume role")
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert _DOMAIN_ID.fullmatch(domain_id), f"CreateDomain answered id {domain_id!r}, not a domain id"
    ctx.on_cleanup(_teardown(lambda: _delete_domain(dz, domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    status = dz.get_domain(identifier=domain_id)["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = dz.get_domain(identifier=domain_id)["status"]
    assert status == "AVAILABLE", f"the new domain settled as {status!r}, expected 'AVAILABLE'"
    return domain_id


def _run_event_of_size(size: int, job: str) -> bytes:
    """A COMPLETE OpenLineage run event padded through a job documentation facet to ``size`` bytes."""
    event = {
        "eventType": "COMPLETE",
        "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "run": {"runId": str(uuid.uuid4())},
        "job": {
            "namespace": "sim2real-size",
            "name": job,
            "facets": {"documentation": {
                "_producer": "https://example.com/sim2real-size",
                "_schemaURL": "https://example.com/openlineage/facets/1-0-1/DocumentationJobFacet.json",
                "description": "",
            }},
        },
        "inputs": [],
        "outputs": [],
        "producer": "https://example.com/sim2real-size",
        "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/RunEvent",
    }
    unpadded = len(json.dumps(event).encode())
    event["job"]["facets"]["documentation"]["description"] = "d" * (size - unpadded)
    body = json.dumps(event).encode()
    assert len(body) == size, f"built a {len(body)}-byte event, wanted {size}"
    return body


def _settled_status(dz, domain_id: str, event_id: str) -> str:
    deadline = time.monotonic() + 180
    while True:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["processingStatus"]
        if status not in ("REQUESTED", "PROCESSING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"lineage event still {status!r} after 180 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A lineage run event of exactly 300000 bytes is accepted, processed and stored whole, while
    one byte more is refused with ValidationException and leaves no event in the domain.
    """
    dz = ctx.client("datazone")
    domain_id = _available_domain(ctx)

    over = _run_event_of_size(_EVENT_LIMIT + 1, "over-limit")
    got = _refused(lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=over))
    expected = ("ValidationException",
                "1 validation error detected: Value at 'event' failed to satisfy constraint: "
                f"Member must have length less than or equal to {_EVENT_LIMIT}")
    assert got == expected, f"a {_EVENT_LIMIT + 1}-byte event was answered {got!r}, expected {expected!r}"

    at_limit = _run_event_of_size(_EVENT_LIMIT, "at-limit")
    event_id = dz.post_lineage_event(domainIdentifier=domain_id, event=at_limit)["id"]
    assert _EVENT_ID.fullmatch(event_id), f"PostLineageEvent answered id {event_id!r}, not a lineage event id"
    status = _settled_status(dz, domain_id, event_id)
    assert status == "SUCCESS", f"the {_EVENT_LIMIT}-byte event was processed as {status!r}"

    stored = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["event"].read()
    assert len(stored) == _EVENT_LIMIT, f"the stored event holds {len(stored)} bytes, expected {_EVENT_LIMIT}"
    assert json.loads(stored)["job"]["name"] == "at-limit", "the stored event names another job"

    pages = dz.get_paginator("list_lineage_events").paginate(domainIdentifier=domain_id)
    listed = sorted(e["id"] for page in pages for e in page["items"])
    assert listed == [event_id], f"the domain lists {len(listed)} events, expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
