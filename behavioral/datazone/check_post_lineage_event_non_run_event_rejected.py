"""post-lineage-event-non-run-event-rejected."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-lineage-event-non-run-event-rejected"
GROUP = "data-lineage"
SERVICES = ["datazone"]

_DATAZONE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}
_ONLY_RUN_EVENTS = "Event not supported. Only OpenLineage JobRun events are supported."


def _domain_is_gone(exc: ClientError) -> bool:
    """A deleted domain answers not-found, or an access denial with no message."""
    err = exc.response["Error"]
    return err["Code"] == "ResourceNotFoundException" or (
        err["Code"] == "AccessDeniedException" and not err.get("Message"))


def _drop_domain(dz, domain_id: str) -> None:
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if not _domain_is_gone(exc):
            raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            status = dz.get_domain(identifier=domain_id)["status"]
        except ClientError as exc:
            if _domain_is_gone(exc):
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"domain still {status} four minutes after its delete")


def _own_domain(ctx, dz):
    """A V1 domain owned by this check, run by an execution role it creates."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dzlin-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_DATAZONE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop_role)
    name = ctx.unique_name("sim2real-dzlin-")
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # a just-created role is not yet assumable by DataZone: IAM propagation
            err = exc.response["Error"]
            if not err.get("Message", "").startswith("Unable to assume role") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _drop_domain(dz, domain_id))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING", f"domain went to {status!r} instead of AVAILABLE"
        assert time.monotonic() < deadline, "domain not AVAILABLE within five minutes"
        time.sleep(2)



def _until(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)



def _refusal(fn):
    """The (code, message) of a refused call; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the post to be refused, it returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """PostLineageEvent accepts an OpenLineage run event but refuses a dataset event and a body that
    is not JSON with ValidationException, and the refused posts leave no event behind.
    """
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, dz)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    producer = "https://example.com/sim2real-catalog"
    run_id = str(uuid.uuid4())

    accepted = dz.post_lineage_event(domainIdentifier=domain_id, event=json.dumps({
        "eventType": "COMPLETE", "eventTime": now, "run": {"runId": run_id},
        "job": {"namespace": "sim2real-catalog", "name": "snapshot"},
        "inputs": [], "outputs": [], "producer": producer,
        "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/RunEvent",
    }).encode())

    dataset_event = json.dumps({
        "eventTime": now, "producer": producer,
        "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/DatasetEvent",
        "dataset": {"namespace": "sim2real-catalog", "name": "accounts"},
    }).encode()
    got = _refusal(lambda: dz.post_lineage_event(domainIdentifier=domain_id, event=dataset_event))
    assert got == ("ValidationException", _ONLY_RUN_EVENTS), f"a dataset event gave {got!r}"
    got = _refusal(lambda: dz.post_lineage_event(domainIdentifier=domain_id,
                                                 event=b"eventType=COMPLETE"))
    assert got == ("ValidationException", _ONLY_RUN_EVENTS), f"a non-JSON body gave {got!r}"

    _until(lambda: dz.get_lineage_event(domainIdentifier=domain_id,
                                        identifier=accepted["id"])["processingStatus"],
           lambda s: s not in ("REQUESTED", "PROCESSING"), "accepted event processing")
    ids = [e["id"] for e in dz.list_lineage_events(domainIdentifier=domain_id)["items"]]
    assert ids == [accepted["id"]], f"the domain lists {len(ids)} events, expected only the run event"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
