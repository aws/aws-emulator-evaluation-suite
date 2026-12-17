"""run-completion-event-settles-job-node-after-start."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-completion-event-settles-job-node-after-start"
GROUP = "lineage"
SERVICES = ["glue"]

_RUN_EVENT_SCHEMA = "https://example.com/spec/2-0-2/OpenLineage.json#/$defs/RunEvent"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _iso(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _node(glue, identifier: str):
    """The lineage node, or None while the graph does not hold it yet."""
    try:
        return glue.get_lineage_node(Identifier=identifier)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return None
        raise


def _forms(node: dict) -> dict:
    return {f["TypeName"]: json.loads(f["Content"]) for f in node.get("FormsOutput", [])}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A run's START event opens a job node whose run is not yet terminal; its COMPLETE event settles
    that same node, reading both inputs and feeding the output, COMPLETE at the completion time.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/catalog-lineage-publish-api.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-glue-ple-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    started = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    finished = started + datetime.timedelta(seconds=3)
    run_id = str(uuid.uuid4())
    job_id = f"{bucket}.invoice-join"
    left = ctx.time_left()
    budget = 240.0 if left is None else max(20.0, (left - 60.0) / 2)

    def post(kind: str, at: datetime.datetime) -> None:
        answer = glue.post_lineage_event(Event=json.dumps({
            "eventType": kind,
            "eventTime": _iso(at),
            "producer": "https://example.com/warehouse/invoice-join",
            "schemaURL": _RUN_EVENT_SCHEMA,
            "run": {"runId": run_id},
            "job": {"namespace": bucket, "name": "invoice-join"},
            "inputs": [{"namespace": f"s3://{bucket}", "name": "invoices"},
                       {"namespace": f"s3://{bucket}", "name": "customers"}],
            "outputs": [{"namespace": f"s3://{bucket}", "name": "billed"}],
        }))
        answer.pop("ResponseMetadata", None)
        assert answer == {}, f"PostLineageEvent answered {answer!r} to the {kind} event, expected {{}}"

    def await_job(settled, what: str) -> dict:
        deadline = time.monotonic() + budget
        node = _node(glue, job_id)
        while node is None or not settled(node):
            assert time.monotonic() < deadline, f"no {what} job node within {budget:.0f}s; last read {node!r}"
            time.sleep(2)
            node = _node(glue, job_id)
        return node

    post("START", started)
    opened = await_job(lambda n: "JobRun" in _forms(n), "running")
    opened_run = _forms(opened)
    assert opened_run["JobRun"].get("status") not in ("COMPLETE", "FAIL", "ABORT"), (
        f"after only the START event the run form is {opened_run['JobRun']!r}, already terminal"
    )
    assert opened_run["Job"].get("latestRunId") == f"{job_id}/{run_id}", (
        f"after the START event the job's run form is {opened_run['Job']!r}"
    )

    post("COMPLETE", finished)
    job = await_job(lambda n: _forms(n).get("JobRun", {}).get("status") == "COMPLETE", "completed")
    assert job["Id"] == opened["Id"], "the completion event settled a different job node than START opened"

    forms = _forms(job)
    assert forms["Job"].get("latestRunId") == f"{job_id}/{run_id}", f"the job's run form is {forms['Job']!r}"
    assert forms["JobRun"].get("endTime") == _iso(finished), (
        f"the run ended at {forms['JobRun'].get('endTime')!r}, not the completion event's time"
    )
    assert (job["TypeName"], job["Name"]) == ("JobLineageNode", "invoice-join"), (
        f"the job node is a {job['TypeName']!r} named {job['Name']!r}"
    )

    invoices = glue.get_lineage_node(Identifier=f"s3://{bucket}/invoices")
    customers = glue.get_lineage_node(Identifier=f"s3://{bucket}/customers")
    billed = glue.get_lineage_node(Identifier=f"s3://{bucket}/billed")
    assert sorted(n["Id"] for n in job["UpstreamNodes"]) == sorted([invoices["Id"], customers["Id"]]), (
        f"the job reads {job['UpstreamNodes']!r}, not both input datasets"
    )
    assert job["DownstreamNodes"] == [{"Id": billed["Id"]}], f"the job feeds {job['DownstreamNodes']!r}"
    for source in (invoices, customers):
        assert source["DownstreamNodes"] == [{"Id": job["Id"]}], (
            f"{source['Name']!r} feeds {source['DownstreamNodes']!r}, not the job node"
        )
        assert source["UpstreamNodes"] == [], f"{source['Name']!r} has upstream {source['UpstreamNodes']!r}"
    assert billed["UpstreamNodes"] == [{"Id": job["Id"]}], f"the output is fed by {billed['UpstreamNodes']!r}"
    assert billed["TypeName"] == "DatasetLineageNode", f"the output node has type {billed['TypeName']!r}"
    assert billed["EventTimestamp"] == finished, (
        f"the output node's event time is {billed['EventTimestamp']!r}, not the completion time {finished!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
