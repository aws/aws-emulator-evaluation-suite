"""lineage-abort-run-event-moves-job-run-to-abort."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-abort-run-event-moves-job-run-to-abort"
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


def _history(dz, domain_id: str, source: str):
    try:
        return dz.list_lineage_node_history(domainIdentifier=domain_id, identifier=source)["nodes"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A START run event creates a job run node in START; an ABORT event for the same run id moves
    that one node to ABORT rather than creating a second run.
    """
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, dz)
    run_id = str(uuid.uuid4())
    job = {"namespace": "sim2real-batch", "name": "hourly-rollup"}
    run_source = f"{job['namespace']}.{job['name']}/{run_id}"

    def post(event_type: str) -> None:
        body = json.dumps({
            "eventType": event_type,
            "eventTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "run": {"runId": run_id},
            "job": job,
            "inputs": [{"namespace": "sim2real-raw", "name": "clicks"}],
            "outputs": [],
            "producer": "https://example.com/sim2real-scheduler",
            "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/$defs/RunEvent",
        }).encode()
        event_id = dz.post_lineage_event(domainIdentifier=domain_id, event=body)["id"]
        state = _until(
            lambda: dz.get_lineage_event(domainIdentifier=domain_id,
                                         identifier=event_id)["processingStatus"],
            lambda s: s not in ("REQUESTED", "PROCESSING"), f"{event_type} event processing")
        assert state == "SUCCESS", f"{event_type} event processing ended {state!r}"

    def run_status():
        nodes = _history(dz, domain_id, run_source)
        if not nodes:
            return None, []
        node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=nodes[0]["id"])
        forms = {f["formName"]: json.loads(f["content"]) for f in node["formsOutput"]}
        return forms.get("JobRunForm", {}).get("status"), nodes

    post("START")
    status, nodes = _until(run_status, lambda r: r[0] is not None, "job run node after START")
    assert status == "START", f"job run status after START is {status!r}"
    assert nodes[0]["typeName"] == "amazon.datazone.JobRunLineageNodeType", (
        f"the run node is a {nodes[0]['typeName']!r}")
    run_node_id = nodes[0]["id"]

    post("ABORT")
    status, nodes = _until(run_status, lambda r: r[0] == "ABORT", "job run node after ABORT")
    assert [n["id"] for n in nodes] == [run_node_id], (
        f"the aborted run is {len(nodes)} node(s), not the one node the START created")
    node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=run_node_id)
    form = json.loads(next(f["content"] for f in node["formsOutput"] if f["formName"] == "JobRunForm"))
    assert (form["jobRunSourceIdentifier"], form["job"]) == (
        run_source, {"id": f"{job['namespace']}.{job['name']}"}), (
        f"JobRunForm names run {form.get('jobRunSourceIdentifier')!r} of job {form.get('job')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
