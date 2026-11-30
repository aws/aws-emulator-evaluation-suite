"""post-lineage-event-reused-client-token-other-event-conflict-rejected."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-lineage-event-reused-client-token-other-event-conflict-rejected"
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
_CONFLICT = "Conflict exception occurred while processing Lineage Event."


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
    """PostLineageEvent replays the same event under a reused client token as the first event id,
    and refuses a different event under that token with ConflictException, storing nothing for it.
    """
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, dz)

    def event(run_id: str) -> bytes:
        return json.dumps({
            "eventType": "COMPLETE",
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "run": {"runId": run_id},
            "job": {"namespace": "sim2real-loader", "name": "copy-ledger"},
            "inputs": [], "outputs": [],
            "producer": "https://example.com/sim2real-loader",
            "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/RunEvent",
        }).encode()

    token = uuid.uuid4().hex
    first_run, other_run = str(uuid.uuid4()), str(uuid.uuid4())
    first_body = event(first_run)
    first = dz.post_lineage_event(domainIdentifier=domain_id, event=first_body, clientToken=token)
    again = dz.post_lineage_event(domainIdentifier=domain_id, event=first_body, clientToken=token)
    assert again["id"] == first["id"], "the same event under the same token minted a second id"

    got = _refusal(lambda: dz.post_lineage_event(
        domainIdentifier=domain_id, event=event(other_run), clientToken=token))
    assert got == ("ConflictException", _CONFLICT), f"reusing the token for another event gave {got!r}"

    _until(lambda: dz.get_lineage_event(domainIdentifier=domain_id,
                                        identifier=first["id"])["processingStatus"],
           lambda s: s not in ("REQUESTED", "PROCESSING"), "first event processing")
    runs = sorted(e["eventSummary"]["openLineageRunEventSummary"]["runId"]
                  for e in dz.list_lineage_events(domainIdentifier=domain_id)["items"])
    assert runs == [first_run], f"the domain holds events for runs {runs!r}, expected only the first"

    fresh = dz.post_lineage_event(domainIdentifier=domain_id, event=event(other_run),
                                  clientToken=uuid.uuid4().hex)
    assert fresh["id"] != first["id"], "the other event under a new token reused the first id"
    stored = _until(lambda: dz.get_lineage_event(domainIdentifier=domain_id, identifier=fresh["id"]),
                    lambda e: e["processingStatus"] not in ("REQUESTED", "PROCESSING"),
                    "other event processing")
    assert json.loads(stored["event"].read())["run"]["runId"] == other_run, (
        "the event stored under the new token is not the one refused before")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
