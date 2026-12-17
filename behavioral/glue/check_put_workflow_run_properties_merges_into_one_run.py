"""put-workflow-run-properties-merges-into-one-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-workflow-run-properties-merges-into-one-run"
GROUP = "workflow"
SERVICES = ["glue", "iam", "s3"]

_SCRIPT = b"print('run properties merge')\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_job(glue, name: str, role_arn: str, script: str) -> None:
    """CreateJob, retried while the just-created role is not yet assumable by Glue."""
    for attempt in range(10):
        try:
            glue.create_job(
                Name=name,
                Role=role_arn,
                Command={"Name": "pythonshell", "PythonVersion": "3.9", "ScriptLocation": script},
                MaxCapacity=0.0625,
                Timeout=10,
                ExecutionProperty={"MaxConcurrentRuns": 2},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _finished_run(glue, workflow: str, run_id: str) -> dict:
    """The run once its status is terminal."""
    deadline = time.monotonic() + 420
    while True:
        run = glue.get_workflow_run(Name=workflow, RunId=run_id)["Run"]
        if run["Status"] in ("COMPLETED", "STOPPED", "ERROR"):
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow run still {run['Status']!r} after 420 s")
        time.sleep(2)


def _stop_trigger(glue, name: str) -> None:
    try:
        glue.stop_trigger(Name=name)
    except ClientError as exc:
        # An ON_DEMAND trigger is never in a started state, so StopTrigger refuses it.
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "EntityNotFoundException"):
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutWorkflowRunProperties overwrites the keys it names and adds new ones on that run only,
    keeping the run's other keys, a sibling run's properties and the workflow defaults intact.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutWorkflowRunProperties.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-wfprops-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="noop.py", Body=_SCRIPT)

    role = ctx.unique_name("sim2real-wfprops-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_script = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/noop.py"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"),
                             "NoSuchEntity"))

    job = ctx.unique_name("sim2real-wfprops-")
    _create_job(glue, job, role_arn, f"s3://{bucket}/noop.py")
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    workflow = ctx.unique_name("sim2real-wfprops-")
    glue.create_workflow(
        Name=workflow, DefaultRunProperties={"tier": "bronze"}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_workflow(Name=workflow), "EntityNotFoundException"))
    trigger = ctx.unique_name("sim2real-wfprops-")
    glue.create_trigger(
        Name=trigger, WorkflowName=workflow, Type="ON_DEMAND",
        Actions=[{"JobName": job}], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_trigger(Name=trigger), "EntityNotFoundException"))
    ctx.on_cleanup(lambda: _stop_trigger(glue, trigger))

    first = glue.start_workflow_run(Name=workflow, RunProperties={"batch": "7", "mode": "full"})["RunId"]
    second = glue.start_workflow_run(Name=workflow, RunProperties={"batch": "9"})["RunId"]
    for run_id in (first, second):
        done = _finished_run(glue, workflow, run_id)
        assert done["Status"] == "COMPLETED", f"workflow run ended {done['Status']!r}: {done!r}"

    before = glue.get_workflow_run_properties(Name=workflow, RunId=first)["RunProperties"]
    assert before == {"tier": "bronze", "batch": "7", "mode": "full"}, (
        f"run properties before the put were {before!r}, expected the start values over the defaults"
    )

    glue.put_workflow_run_properties(
        Name=workflow, RunId=first, RunProperties={"mode": "delta", "owner": "etl"},
    )

    merged = {"tier": "bronze", "batch": "7", "mode": "delta", "owner": "etl"}
    after = glue.get_workflow_run_properties(Name=workflow, RunId=first)["RunProperties"]
    assert after == merged, f"GetWorkflowRunProperties after the put returned {after!r}, expected {merged!r}"

    run_view = glue.get_workflow_run(Name=workflow, RunId=first)["Run"]["WorkflowRunProperties"]
    assert run_view == merged, f"GetWorkflowRun shows run properties {run_view!r}, expected {merged!r}"

    sibling = glue.get_workflow_run_properties(Name=workflow, RunId=second)["RunProperties"]
    assert sibling == {"tier": "bronze", "batch": "9"}, (
        f"the other run's properties changed to {sibling!r} after a put on the first run"
    )

    defaults = glue.get_workflow(Name=workflow)["Workflow"]["DefaultRunProperties"]
    assert defaults == {"tier": "bronze"}, f"the workflow defaults changed to {defaults!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
