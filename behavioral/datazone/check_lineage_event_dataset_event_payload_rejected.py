"""lineage-event-dataset-event-payload-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-event-dataset-event-payload-rejected"
GROUP = "validation"
SERVICES = ["datazone"]

# a lineage event id, as the model's LineageEventIdentifier pattern states it
_LINEAGE_EVENT_ID = re.compile(r"[a-z0-9]{14}")
# a domain id, as the model's DomainId pattern states it
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")

_DATAZONE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }
    ],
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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _domain_listed(dz, domain_id: str) -> bool:
    pages = dz.get_paginator("list_domains").paginate()
    return any(d["id"] == domain_id for page in pages for d in page["items"])


def _drop_domain(dz, domain_id: str) -> None:
    """Delete the domain and wait until it leaves ListDomains, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 300
    while _domain_listed(dz, domain_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still listed 300 s after DeleteDomain")
        time.sleep(2)


def _own_domain(ctx, dz, iam) -> str:
    """A V1 domain with its own execution role, AVAILABLE, both torn down at the end."""
    role_name = ctx.unique_name("sim2real-dzlv-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_DATAZONE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=ctx.unique_name("sim2real-dzlv-"),
                description="sim2real lineage payload validation",
                domainExecutionRole=role_arn,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # a new role is not assumable by the service until IAM has propagated it
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or "assume role" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    domain_id = created["id"]
    ctx.on_cleanup(lambda: _drop_domain(dz, domain_id))
    assert _DOMAIN_ID.fullmatch(domain_id), (
        f"CreateDomain returned id {domain_id!r}, not dzd_ or dzd- and up to 36 id characters"
    )

    deadline = time.monotonic() + min(600, max(60, ctx.time_left() - 180))
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING", f"domain {domain_id!r} reached {status!r}, not AVAILABLE"
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still {status!r} at the deadline")
        time.sleep(2)


def _run_event(run_id: str, event_type: str, job: str) -> bytes:
    """An OpenLineage RunEvent for one job run, stamped with the current time."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return json.dumps({
        "eventType": event_type,
        "eventTime": now,
        "producer": "https://example.com/sim2real/lineage-producer",
        "schemaURL": "https://example.com/sim2real/openlineage/2-0-2.json#/$defs/RunEvent",
        "run": {"runId": run_id},
        "job": {"namespace": "sim2real-validation", "name": job},
        "inputs": [],
        "outputs": [],
    }).encode()


def _event_status(dz, domain_id: str, event_id: str):
    """The event's processingStatus, or None once GetLineageEvent answers not-found."""
    try:
        return dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)[
            "processingStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_gone(dz, domain_id: str, event_id: str, budget_s: float) -> None:
    """Poll GetLineageEvent until the deleted event answers not-found."""
    deadline = time.monotonic() + budget_s
    while _event_status(dz, domain_id, event_id) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"lineage event still readable {budget_s} s after its delete")
        time.sleep(2)


def _retire_event(dz, domain_id: str, event_id: str) -> None:
    """Teardown: let processing finish, delete the event once, and wait until it is gone."""
    deadline = time.monotonic() + 120
    status = _event_status(dz, domain_id, event_id)
    while status in ("REQUESTED", "PROCESSING"):
        if time.monotonic() > deadline:
            raise AssertionError(f"lineage event still {status!r} at teardown")
        time.sleep(2)
        status = _event_status(dz, domain_id, event_id)
    if status is None:
        return
    if status != "DELETE_PENDING":
        dz.delete_lineage_event(domainIdentifier=domain_id, identifier=event_id)
    _await_gone(dz, domain_id, event_id, 120)


def _stored_event(dz, domain_id: str, event_id: str) -> dict:
    """The event GetLineageEvent returns for ``event_id``, parsed from its payload."""
    payload = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["event"]
    return json.loads(payload.read() if hasattr(payload, "read") else payload)


def _listed_ids(dz, domain_id: str, status) -> set:
    """Every lineage event id the domain lists, optionally filtered by processing status."""
    ids = set()
    kwargs = {"domainIdentifier": domain_id}
    if status:
        kwargs["processingStatus"] = status
    while True:
        page = dz.list_lineage_events(**kwargs)
        ids.update(item["id"] for item in page.get("items", []))
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """PostLineageEvent accepts only OpenLineage run events: a DatasetEvent is refused with
    ValidationException and stored nowhere, while a run event posted after it is accepted.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _own_domain(ctx, dz, iam)

    job = ctx.unique_name("sim2real-job-")
    dataset_event = json.dumps(
        {
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "producer": "https://example.com/sim2real/lineage-producer",
            "schemaURL": "https://example.com/sim2real/openlineage/2-0-2.json#/$defs/DatasetEvent",
            "dataset": {"namespace": "sim2real-validation", "name": job + "-table"},
        }
    ).encode()
    got = _refusal(lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=dataset_event))
    assert got == (
        "ValidationException", "Event not supported. Only OpenLineage JobRun events are supported."
    ), f"posting an OpenLineage DatasetEvent answered {got!r}"

    # a run event posted after the refusal: once it is listed, nothing else is
    accepted = dz.post_lineage_event(
        domainIdentifier=domain_id, event=_run_event(str(uuid.uuid4()), "COMPLETE", job)
    )
    run_event_id = accepted["id"]
    assert _LINEAGE_EVENT_ID.fullmatch(run_event_id), (
        f"PostLineageEvent returned id {run_event_id!r}, not 14 lowercase letters or digits"
    )
    ctx.on_cleanup(lambda: _retire_event(dz, domain_id, run_event_id))

    deadline = time.monotonic() + 120
    ids = _listed_ids(dz, domain_id, None)
    while run_event_id not in ids:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListLineageEvents never listed the run event; saw {len(ids)} id(s)")
        time.sleep(2)
        ids = _listed_ids(dz, domain_id, None)
    assert ids == {run_event_id}, (
        f"the check's own domain lists {len(ids)} lineage events, expected only the run event"
    )

    stored = _stored_event(dz, domain_id, run_event_id)
    assert stored["job"]["name"] == job and stored["eventType"] == "COMPLETE", (
        f"the accepted run event reads back as job {stored.get('job')!r}, "
        f"eventType {stored.get('eventType')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
