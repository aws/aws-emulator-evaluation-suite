"""get-trigger-returns-each-member-create-trigger-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-trigger-returns-each-member-create-trigger-set"
GROUP = "trigger"
SERVICES = ["glue"]

_SCRIPT = b"print('nightly step')\n"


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


def _script_bucket(ctx) -> str:
    """A bucket holding the job script, so each job points at code that exists."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-trgmem-")
    args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="steps/step.py", Body=_SCRIPT)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key="steps/step.py"), "NoSuchBucket")
    )
    return bucket


def _job_role(ctx, bucket: str) -> str:
    """A role Glue may assume that can read the script and write its own job logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-trgmem-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/steps/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="steps", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="steps"), "NoSuchEntity")
    )
    return role["Role"]["Arn"]


def _make_job(ctx, glue, role_arn: str, bucket: str, prefix: str) -> str:
    """A minimal Python shell job; CreateJob is retried while the new role propagates."""
    name = ctx.unique_name(prefix)
    for attempt in range(8):
        try:
            glue.create_job(
                Name=name, Role=role_arn, MaxCapacity=0.0625, Timeout=5,
                Command={"Name": "pythonshell", "PythonVersion": "3.9",
                         "ScriptLocation": f"s3://{bucket}/steps/step.py"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    return name


def _make_trigger(ctx, glue, **spec) -> dict:
    """Create a trigger, register its delete, and return what GetTrigger reads back."""
    glue.create_trigger(Tags={"sim2real": CHECK}, **spec)
    ctx.on_cleanup(
        _teardown(lambda n=spec["Name"]: glue.delete_trigger(Name=n), "EntityNotFoundException")
    )
    return glue.get_trigger(Name=spec["Name"])["Trigger"]


def _same_members(label: str, spec: dict, got: dict) -> None:
    """Every member the create set reads back with the value it was given."""
    for member, sent in spec.items():
        if member == "Predicate":
            sent_conds = sorted(json.dumps(c, sort_keys=True) for c in sent["Conditions"])
            got_conds = sorted(json.dumps(c, sort_keys=True) for c in got[member]["Conditions"])
            assert (got[member]["Logical"], got_conds) == (sent["Logical"], sent_conds), (
                f"{label} trigger Predicate read back {got[member]!r}, created with {sent!r}"
            )
            continue
        assert got.get(member) == sent, (
            f"{label} trigger {member} read back {got.get(member)!r}, created with {sent!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTrigger returns each member CreateTrigger set, for a conditional and an event trigger
    in a workflow and a scheduled one, and none of them starts unless asked to.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_CreateTrigger.html
    """
    glue = ctx.client("glue")
    bucket = _script_bucket(ctx)
    role_arn = _job_role(ctx, bucket)
    watched = _make_job(ctx, glue, role_arn, bucket, "sim2real-trgmem-src-")
    sibling = _make_job(ctx, glue, role_arn, bucket, "sim2real-trgmem-sib-")
    follower = _make_job(ctx, glue, role_arn, bucket, "sim2real-trgmem-dst-")

    flow = ctx.unique_name("sim2real-trgmem-flow-")
    glue.create_workflow(Name=flow, Description="ordered steps", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_workflow(Name=flow), "EntityNotFoundException"))

    event_spec = {
        "Name": ctx.unique_name("sim2real-trgmem-evt-"),
        "Type": "EVENT",
        "WorkflowName": flow,
        "Description": "start the flow after a batch of events",
        "EventBatchingCondition": {"BatchSize": 5, "BatchWindow": 300},
        "Actions": [{"JobName": watched}, {"JobName": sibling}],
    }
    conditional_spec = {
        "Name": ctx.unique_name("sim2real-trgmem-cond-"),
        "Type": "CONDITIONAL",
        "WorkflowName": flow,
        "Description": "run the follower once either upstream job ends",
        "Predicate": {
            "Logical": "ANY",
            "Conditions": [
                {"LogicalOperator": "EQUALS", "JobName": watched, "State": "SUCCEEDED"},
                {"LogicalOperator": "EQUALS", "JobName": sibling, "State": "FAILED"},
            ],
        },
        "Actions": [{
            "JobName": follower,
            "Arguments": {"--stage": "nightly", "--batch": "7"},
            "Timeout": 4,
            "NotificationProperty": {"NotifyDelayAfter": 2},
        }],
    }
    # A leap-day cron, so the trigger would fire only rarely even if it were started.
    scheduled_spec = {
        "Name": ctx.unique_name("sim2real-trgmem-cron-"),
        "Type": "SCHEDULED",
        "Description": "leap-day run",
        "Schedule": "cron(15 3 29 2 ? *)",
        "Actions": [{"JobName": follower, "Arguments": {"--stage": "leap"}}],
    }

    for label, spec in (("event", event_spec), ("conditional", conditional_spec),
                        ("scheduled", scheduled_spec)):
        got = _make_trigger(ctx, glue, **spec)
        _same_members(label, spec, got)
        assert got["State"] == "CREATED", (
            f"{label} trigger created without StartOnCreation is in state {got['State']!r}"
        )

    graph = glue.get_workflow(Name=flow, IncludeGraph=True)["Workflow"]["Graph"]
    in_graph = {n["Name"] for n in graph.get("Nodes", []) if n["Type"] == "TRIGGER"}
    assert in_graph == {event_spec["Name"], conditional_spec["Name"]}, (
        f"the workflow graph holds trigger nodes {sorted(in_graph)!r}; expected the event and "
        "conditional triggers created in it, and not the scheduled one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
