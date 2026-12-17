"""get-triggers-items-agree-with-get-trigger."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-triggers-items-agree-with-get-trigger"
GROUP = "trigger"
SERVICES = ["glue"]

_COMPARED = (
    "Actions", "Description", "EventBatchingCondition", "Id", "Name", "Predicate", "Schedule",
    "State", "Type", "WorkflowName",
)


def _guard(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _own_triggers(glue, names: set[str], **kwargs) -> list[dict]:
    """Every GetTriggers item whose name is one of ``names``, following NextToken to the end."""
    found, token = [], None
    for _ in range(200):
        page = glue.get_triggers(**kwargs, **({"NextToken": token} if token else {}))
        found.extend(t for t in page["Triggers"] if t["Name"] in names)
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("GetTriggers kept returning NextToken after 200 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each trigger a GetTriggers page lists carries the same members GetTrigger returns for it,
    across event, conditional and scheduled triggers, and a job filter keeps only its starter.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-trgcmp-").lower()
    _bucket(ctx, s3, bucket)
    ctx.on_cleanup(_guard(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="etl/noop.py", Body=b"print('noop')\n")

    role = ctx.unique_name("sim2real-trgcmp-role-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read-script",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                           "Resource": f"arn:aws:s3:::{bucket}/etl/*"}],
        }),
    )
    ctx.on_cleanup(_guard(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"), "NoSuchEntity"
    ))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    jobs = []
    for label in ("first", "second"):
        job = ctx.unique_name(f"sim2real-trgcmp-{label}-")
        glue.create_job(
            Name=job,
            Role=role_arn,
            Command={"Name": "pythonshell", "ScriptLocation": f"s3://{bucket}/etl/noop.py",
                     "PythonVersion": "3.9"},
            MaxCapacity=0.0625,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_guard(lambda j=job: glue.delete_job(JobName=j), "EntityNotFoundException"))
        jobs.append(job)
    first_job, second_job = jobs

    workflow = ctx.unique_name("sim2real-trgcmp-wf-")
    glue.create_workflow(Name=workflow, Description="ordered pair of jobs", Tags={"sim2real": CHECK})
    ctx.on_cleanup(_guard(
        lambda: glue.delete_workflow(Name=workflow), "EntityNotFoundException"
    ))

    event_trigger = ctx.unique_name("sim2real-trgcmp-event-")
    glue.create_trigger(
        Name=event_trigger,
        WorkflowName=workflow,
        Type="EVENT",
        Actions=[{"JobName": first_job}],
        EventBatchingCondition={"BatchSize": 4, "BatchWindow": 600},
        Description="starts the first job after a batch of events",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_trigger(Name=event_trigger), "EntityNotFoundException"
    ))

    conditional_trigger = ctx.unique_name("sim2real-trgcmp-cond-")
    glue.create_trigger(
        Name=conditional_trigger,
        WorkflowName=workflow,
        Type="CONDITIONAL",
        Predicate={"Logical": "ANY",
                   "Conditions": [{"LogicalOperator": "EQUALS", "JobName": first_job,
                                   "State": "SUCCEEDED"}]},
        Actions=[{"JobName": second_job, "Arguments": {"--stage": "two"}, "Timeout": 15}],
        Description="runs the second job once the first succeeds",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_trigger(Name=conditional_trigger), "EntityNotFoundException"
    ))

    scheduled_trigger = ctx.unique_name("sim2real-trgcmp-sched-")
    glue.create_trigger(
        Name=scheduled_trigger,
        Type="SCHEDULED",
        Schedule="cron(40 2 1 1 ? *)",
        Actions=[{"JobName": first_job}],
        StartOnCreation=False,
        Description="yearly run of the first job, never activated",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_trigger(Name=scheduled_trigger), "EntityNotFoundException"
    ))

    own = {event_trigger, conditional_trigger, scheduled_trigger}
    listed = _own_triggers(glue, own, MaxResults=2)
    listed_names = sorted(t["Name"] for t in listed)
    assert listed_names == sorted(own), (
        f"GetTriggers paged by 2 listed {listed_names!r} of the three triggers {sorted(own)!r}"
    )

    # members each create call gave a value, which both reads must therefore carry
    given = {
        event_trigger: ("Actions", "Description", "EventBatchingCondition", "Type",
                        "WorkflowName"),
        conditional_trigger: ("Actions", "Description", "Predicate", "Type", "WorkflowName"),
        scheduled_trigger: ("Actions", "Description", "Schedule", "Type"),
    }
    for item in listed:
        single = glue.get_trigger(Name=item["Name"])["Trigger"]
        for source, view in (("GetTriggers", item), ("GetTrigger", single)):
            # no trigger here is started, so every one stays CREATED
            assert view.get("State") == "CREATED", (
                f"{source} State for {item['Name']!r} is {view.get('State')!r}, expected CREATED"
            )
            missing = [m for m in given[item["Name"]] if view.get(m) is None]
            assert not missing, f"{source} omitted {missing!r} for {item['Name']!r}"
        for member in _COMPARED:
            assert item.get(member) == single.get(member), (
                f"{member} differs for {item['Name']!r}: GetTriggers {item.get(member)!r}, "
                f"GetTrigger {single.get(member)!r}"
            )

    by_name = {t["Name"]: t for t in listed}
    assert by_name[event_trigger]["EventBatchingCondition"] == {"BatchSize": 4, "BatchWindow": 600}, (
        f"event trigger batching condition: {by_name[event_trigger].get('EventBatchingCondition')!r}"
    )
    assert by_name[conditional_trigger]["WorkflowName"] == workflow, (
        f"conditional trigger workflow: {by_name[conditional_trigger].get('WorkflowName')!r}"
    )
    assert by_name[conditional_trigger]["Actions"] == [
        {"JobName": second_job, "Arguments": {"--stage": "two"}, "Timeout": 15}
    ], f"conditional trigger actions: {by_name[conditional_trigger]['Actions']!r}"
    assert by_name[scheduled_trigger]["Schedule"] == "cron(40 2 1 1 ? *)", (
        f"scheduled trigger schedule: {by_name[scheduled_trigger].get('Schedule')!r}"
    )
    assert by_name[scheduled_trigger]["State"] == "CREATED", (
        f"a scheduled trigger created without StartOnCreation is {by_name[scheduled_trigger]['State']!r}"
    )

    starters = sorted(t["Name"] for t in _own_triggers(glue, own, DependentJobName=second_job))
    assert starters == [conditional_trigger], (
        f"GetTriggers for the second job returned own triggers {starters!r}, "
        f"expected only the conditional trigger that starts it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
