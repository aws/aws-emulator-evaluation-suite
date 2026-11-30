"""lineage-event-client-token-reuse-with-changed-body-conflict-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-event-client-token-reuse-with-changed-body-conflict-rejected"
GROUP = "idempotency"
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
    role_name = ctx.unique_name("sim2real-dzlt-")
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
                name=ctx.unique_name("sim2real-dzlt-"),
                description="sim2real lineage idempotency",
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
    return json.dumps(
        {
            "eventType": event_type,
            "eventTime": now,
            "producer": "https://example.com/sim2real/lineage-producer",
            "schemaURL": "https://example.com/sim2real/openlineage/2-0-2.json#/$defs/RunEvent",
            "run": {"runId": run_id},
            "job": {"namespace": "sim2real-idempotency", "name": job},
            "inputs": [],
            "outputs": [],
        }
    ).encode()


def _stored_event(dz, domain_id: str, event_id: str) -> dict:
    """The event GetLineageEvent returns for ``event_id``, parsed from its payload."""
    payload = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["event"]
    return json.loads(payload.read() if hasattr(payload, "read") else payload)


def _listed_ids(dz, domain_id: str) -> set:
    ids = set()
    kwargs = {"domainIdentifier": domain_id}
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
    """A PostLineageEvent client token replayed with the same event returns the first event's id,
    and replayed with a different event is refused with ConflictException, storing nothing new.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _own_domain(ctx, dz, iam)

    run_id = str(uuid.uuid4())
    job = ctx.unique_name("sim2real-job-")
    token = str(uuid.uuid4())
    start = _run_event(run_id, "START", job)

    first = dz.post_lineage_event(domainIdentifier=domain_id, event=start, clientToken=token)
    first_id = first["id"]
    assert _LINEAGE_EVENT_ID.fullmatch(first_id), (
        f"PostLineageEvent returned id {first_id!r}, not 14 lowercase letters or digits"
    )
    assert first["domainId"] == domain_id, (
        f"PostLineageEvent answered domain {first['domainId']!r}, expected {domain_id!r}"
    )

    replay = dz.post_lineage_event(domainIdentifier=domain_id, event=start, clientToken=token)
    assert replay["id"] == first_id, (
        f"the same event under the same token was stored again: ids {first_id!r} then "
        f"{replay['id']!r}"
    )

    changed = _run_event(run_id, "COMPLETE", job)
    got = _refusal(
        lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=changed, clientToken=token)
    )
    assert got == ("ConflictException", "Conflict exception occurred while processing Lineage Event."), (
        f"a different event under a used token answered {got!r}"
    )

    stored = _stored_event(dz, domain_id, first_id)
    assert stored["eventType"] == "START" and stored["run"]["runId"] == run_id, (
        f"the stored event changed after the refused post: eventType {stored.get('eventType')!r}, "
        f"runId {stored.get('run', {}).get('runId')!r}"
    )

    # the refused event is accepted under a token of its own
    fresh = dz.post_lineage_event(
        domainIdentifier=domain_id, event=changed, clientToken=str(uuid.uuid4())
    )
    assert _LINEAGE_EVENT_ID.fullmatch(fresh["id"]), (
        f"PostLineageEvent under a fresh token returned id {fresh['id']!r}, not 14 lowercase "
        "letters or digits"
    )
    assert fresh["id"] != first_id, (
        f"a new token returned the first event's id {first_id!r} instead of a new event"
    )
    later = _stored_event(dz, domain_id, fresh["id"])
    assert later["eventType"] == "COMPLETE", (
        f"the event posted under a fresh token reads back as {later.get('eventType')!r}"
    )

    # once the later post is listed, the domain holds exactly the two accepted events
    expected = {first_id, fresh["id"]}
    deadline = time.monotonic() + 120
    ids = _listed_ids(dz, domain_id)
    while not expected <= ids:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListLineageEvents never listed both accepted posts; saw {len(ids)} id(s)"
            )
        time.sleep(2)
        ids = _listed_ids(dz, domain_id)
    assert ids == expected, (
        f"the check's own domain lists {len(ids)} lineage events, expected only the two "
        "accepted posts"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
