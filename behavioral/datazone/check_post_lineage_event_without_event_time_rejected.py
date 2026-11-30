"""post-lineage-event-without-event-time-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-lineage-event-without-event-time-rejected"
GROUP = "lineage"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PLAIN_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzlv-role-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _domain_listed(dz, domain_id: str):
    """The domain's ListDomains status, or None once it no longer appears."""
    for page in dz.get_paginator("list_domains").paginate():
        for item in page["items"]:
            if item["id"] == domain_id:
                return item["status"]
    return None


def _delete_domain_and_wait(dz, domain_id: str) -> None:
    """Delete the domain and poll until it is gone, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while True:
        status = _domain_listed(dz, domain_id)
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after its delete")
        time.sleep(2)


def _domain(ctx, dz) -> str:
    role_arn = _exec_role(ctx)
    name = ctx.unique_name("sim2real-dzlv-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK}
            )
            break
        except ClientError as exc:
            # A freshly created role can take a few seconds before DataZone may assume it.
            if "assume role" not in exc.response["Error"].get("Message", "") or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    domain_id = created["id"]
    assert _DOMAIN_ID.match(domain_id), f"CreateDomain returned a {len(domain_id)}-char id of unexpected shape"
    ctx.on_cleanup(lambda did=domain_id: _delete_domain_and_wait(dz, did))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _processed(dz, domain_id: str, event_id: str) -> str:
    """Poll the posted event until DataZone reports a terminal processing status."""
    deadline = time.monotonic() + 240
    while True:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)[
            "processingStatus"
        ]
        if status in ("SUCCESS", "FAILED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"lineage event still {status!r} when the wait ran out")
        time.sleep(2)


def _run_event(namespace: str, job: str, run_id: str, source: str, target: str) -> bytes:
    """An OpenLineage COMPLETE run event reading ``source`` and writing ``target``."""
    event = {
        "eventType": "COMPLETE",
        "eventTime": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "producer": "https://example.com/lineage-producer",
        "schemaURL": "https://example.com/spec/2-0-2/OpenLineage.json#/$defs/RunEvent",
        "run": {"runId": run_id},
        "job": {"namespace": namespace, "name": job},
        "inputs": [{"namespace": namespace, "name": source}],
        "outputs": [{"namespace": namespace, "name": target}],
    }
    return json.dumps(event).encode()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A run event without its required eventTime is refused and its output dataset never
    becomes a lineage node, while a sibling event carrying eventTime is processed into one.
    """
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, dz)
    ns = ctx.unique_name("sim2real-ns-")
    target_id, refused_id = f"{ns}/ledger_out", f"{ns}/ledger_refused"
    complete = json.loads(_run_event(ns, "ledger-load", str(uuid.uuid4()), "ledger_in", "ledger_out"))
    refused = json.loads(_run_event(ns, "ledger-load", str(uuid.uuid4()), "ledger_in", "ledger_refused"))
    broken = {k: v for k, v in refused.items() if k != "eventTime"}

    got = _refusal(
        lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=json.dumps(broken).encode())
    )
    assert got == (
        "ValidationException", "Event not supported. Only OpenLineage JobRun events are supported."
    ), f"an event without eventTime gave {got!r}"

    posted = dz.post_lineage_event(domainIdentifier=domain_id, event=json.dumps(complete).encode())
    event_id = posted["id"]
    assert _PLAIN_ID.match(event_id), f"PostLineageEvent returned a {len(event_id)}-char id of unexpected shape"
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_lineage_event(domainIdentifier=domain_id, identifier=event_id),
            "ResourceNotFoundException",
        )
    )
    status = _processed(dz, domain_id, event_id)
    assert status == "SUCCESS", f"the complete event was processed as {status!r}, expected 'SUCCESS'"
    node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=target_id)
    assert node["sourceIdentifier"] == target_id, (
        f"the accepted event's output node has sourceIdentifier {node.get('sourceIdentifier')!r}"
    )

    absent = _refusal(lambda: dz.get_lineage_node(domainIdentifier=domain_id, identifier=refused_id))
    assert absent == (
        "ResourceNotFoundException",
        "The given LineageNode doesn't exist. Try creating LineageNode before accessing it.",
    ), f"once the accepted event's node exists, the refused event's output dataset read as {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
