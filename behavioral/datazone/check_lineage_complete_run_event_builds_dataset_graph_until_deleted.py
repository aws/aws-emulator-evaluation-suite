"""lineage-complete-run-event-builds-dataset-graph-until-deleted."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-complete-run-event-builds-dataset-graph-until-deleted"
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
_EVENT_GONE = "The given Lineage Event doesn't exist. Try creating Lineage Event before accessing it."
_NODE_GONE = "The given LineageNode doesn't exist. Try creating LineageNode before accessing it."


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


def _not_found(fn):
    """The (code, message) of a refused call; a success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a not-found refusal, the call returned {got!r}")


def _until(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _history(dz, domain_id: str, source: str):
    try:
        return dz.list_lineage_node_history(domainIdentifier=domain_id, identifier=source)["nodes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An OpenLineage COMPLETE run event is stored byte for byte and materialises an output dataset
    node whose upstream job run reads the input dataset; deleting the event removes the event and
    the graph it built.
    """
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, dz)

    run_id = str(uuid.uuid4())
    job_ns, job_name = "sim2real-etl", "nightly-merge"
    src = ("sim2real-landing", "orders_in")
    dst = ("sim2real-curated", "orders_out")
    payload = json.dumps({
        "eventType": "COMPLETE",
        "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "run": {"runId": run_id},
        "job": {"namespace": job_ns, "name": job_name},
        "inputs": [{"namespace": src[0], "name": src[1]}],
        "outputs": [{"namespace": dst[0], "name": dst[1]}],
        "producer": "https://example.com/sim2real-pipeline",
        "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/RunEvent",
    }).encode()

    posted = dz.post_lineage_event(domainIdentifier=domain_id, event=payload)
    event_id = posted["id"]
    assert posted["domainId"] == domain_id, "PostLineageEvent named another domain"

    stored = _until(
        lambda: dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id),
        lambda e: e["processingStatus"] not in ("REQUESTED", "PROCESSING"),
        "lineage event processing")
    assert stored["processingStatus"] == "SUCCESS", (
        f"event processing ended {stored['processingStatus']!r}, expected SUCCESS")
    assert json.loads(stored["event"].read()) == json.loads(payload), (
        "GetLineageEvent returned an event body different from the one posted")

    listed = dz.list_lineage_events(domainIdentifier=domain_id)["items"]
    mine = [e for e in listed if e["id"] == event_id]
    assert len(mine) == 1, f"ListLineageEvents lists the posted event {len(mine)} times"
    summary = mine[0]["eventSummary"]["openLineageRunEventSummary"]
    assert (summary["eventType"], summary["runId"], summary["job"]) == (
        "COMPLETE", run_id, {"namespace": job_ns, "name": job_name}), (
        f"event summary {summary!r} does not describe the posted run")

    out_nodes = _until(lambda: _history(dz, domain_id, f"{dst[0]}/{dst[1]}"), bool,
                       "output dataset node")
    assert [(n["typeName"], n["name"]) for n in out_nodes] == [
        ("amazon.datazone.DatasetLineageNodeType", dst[1])], (
        f"output dataset history is {out_nodes!r}")
    out_node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=out_nodes[0]["id"])
    assert out_node["downstreamNodes"] == [], (
        f"the output dataset has downstream nodes {out_node['downstreamNodes']!r}")
    assert len(out_node["upstreamNodes"]) == 1, (
        f"the output dataset has {len(out_node['upstreamNodes'])} upstream nodes, expected 1")

    job_run = dz.get_lineage_node(domainIdentifier=domain_id,
                                  identifier=out_node["upstreamNodes"][0]["id"])
    assert (job_run["typeName"], job_run["sourceIdentifier"]) == (
        "amazon.datazone.JobRunLineageNodeType", f"{job_ns}.{job_name}/{run_id}"), (
        f"upstream of the output is {job_run['typeName']!r} {job_run['sourceIdentifier']!r}")
    assert len(job_run["upstreamNodes"]) == 1, (
        f"the job run has {len(job_run['upstreamNodes'])} upstream nodes, expected 1")
    in_node = dz.get_lineage_node(domainIdentifier=domain_id,
                                  identifier=job_run["upstreamNodes"][0]["id"])
    assert (in_node["typeName"], in_node["sourceIdentifier"]) == (
        "amazon.datazone.DatasetLineageNodeType", f"{src[0]}/{src[1]}"), (
        f"upstream of the job run is {in_node['typeName']!r} {in_node['sourceIdentifier']!r}")

    deleted = dz.delete_lineage_event(domainIdentifier=domain_id, identifier=event_id)
    assert deleted["processingStatus"] in ("DELETE_PENDING", "DELETED"), (
        f"DeleteLineageEvent answered {deleted['processingStatus']!r}")
    _until(lambda: _event_or_none(dz, domain_id, event_id), lambda e: e is None,
           "deleted lineage event")
    assert _not_found(lambda: dz.get_lineage_event(
        domainIdentifier=domain_id, identifier=event_id)) == (
        "ResourceNotFoundException", _EVENT_GONE), "the deleted event is still readable"
    remaining = [e["id"] for e in dz.list_lineage_events(domainIdentifier=domain_id)["items"]]
    assert event_id not in remaining, "ListLineageEvents still lists the deleted event"
    _until(lambda: _history(dz, domain_id, f"{dst[0]}/{dst[1]}"), lambda h: h == [],
           "output dataset node after its only event was deleted")
    assert _not_found(lambda: dz.list_lineage_node_history(
        domainIdentifier=domain_id, identifier=f"{dst[0]}/{dst[1]}")) == (
        "ResourceNotFoundException", _NODE_GONE), "the output dataset node outlived its event"


def _event_or_none(dz, domain_id: str, event_id: str):
    try:
        return dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)[
            "processingStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
