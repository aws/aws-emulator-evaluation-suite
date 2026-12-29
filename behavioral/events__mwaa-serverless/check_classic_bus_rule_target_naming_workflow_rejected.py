"""classic-bus-rule-target-naming-workflow-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-bus-rule-target-naming-workflow-rejected"
GROUP = "event-driven-run"
SERVICES = ["events", "mwaa-serverless"]

_GONE_S = 300.0


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _reap_group(logs, name, budget_s=120.0):
    """Delete the log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-classic-").lower()[:63].rstrip("-")
    extra = {}
    # S3 refuses an explicit LocationConstraint for us-east-1.
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **extra)

    def _empty_and_delete():
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if listed:
            res = s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
            if res.get("Errors"):
                raise RuntimeError(f"objects left in the bucket: {res['Errors'][:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, service, statements):
    """A role ``service`` may assume, with ``statements`` as its one inline policy."""
    name = ctx.unique_name("sim2real-xsvc-classic-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="allow",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="allow"),
                             "NoSuchEntity"))
    return arn


def _create_workflow(flows, **kwargs):
    """CreateWorkflow, retried while the new execution role is not yet usable by the service."""
    for attempt in range(10):
        try:
            return flows.create_workflow(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _drop_workflow(flows, arn):
    try:
        flows.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _GONE_S
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workflow still readable {_GONE_S}s after its delete")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {result!r}")


def _targets(events, rule, bus):
    out = []
    for page in events.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus):
        out.extend(page["Targets"])
    return out


@tags("axis:rejection", "cap:c3", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A rule on a Classic EventBridge bus refuses PutTargets for an MWAA Serverless workflow ARN
    and lists no such target, while the same rule accepts a queue target.

    Reference: https://docs.aws.amazon.com/mwaa/latest/mwaa-serverless-userguide/workflows-event-driven.html
    """
    s3, iam, sqs = ctx.client("s3"), ctx.client("iam"), ctx.client("sqs")
    flows, events, logs = ctx.client("mwaa-serverless"), ctx.client("events"), ctx.client("logs")

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="flow/one.yaml", Body=(
        "classic_flow:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    say:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        '      bash_command: "echo classic"\n').encode())
    exec_role = _role(ctx, iam, "airflow-serverless.amazonaws.com", [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}])
    wf_arn = _create_workflow(
        flows, Name=ctx.unique_name("sim2real-xsvc-classic-"), RoleArn=exec_role,
        DefinitionS3Location={"Bucket": bucket, "ObjectKey": "flow/one.yaml"},
        Tags={"sim2real": CHECK})["WorkflowArn"]
    # A workflow created without LoggingConfiguration logs to a group the service creates for it;
    # that group goes once the workflow is gone.
    default_group = f"/aws/mwaa-serverless/{wf_arn.split(':workflow/', 1)[1]}/"
    ctx.on_cleanup(lambda g=default_group: _reap_group(logs, g))
    ctx.on_cleanup(lambda a=wf_arn: _drop_workflow(flows, a))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-classic-q-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bus = ctx.unique_name("sim2real-xsvc-classic-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-classic-rule-")
    events.put_rule(Name=rule, EventBusName=bus, State="ENABLED",
                    EventPattern=json.dumps({"source": ["sim2real.classic"]}),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    role = _role(ctx, iam, "events.amazonaws.com", [
        {"Effect": "Allow", "Action": "airflow-serverless:StartWorkflowRun", "Resource": wf_arn}])

    def _clear_targets():
        ids = [t["Id"] for t in _targets(events, rule, bus)]
        if ids:
            res = events.remove_targets(Rule=rule, EventBusName=bus, Ids=ids, Force=False)
            if res["FailedEntryCount"]:
                raise RuntimeError(f"RemoveTargets failed: {res['FailedEntries']!r}")

    ctx.on_cleanup(_teardown(_clear_targets, "ResourceNotFoundException"))

    got = _refusal(lambda: events.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "workflow", "Arn": wf_arn, "RoleArn": role}]))
    assert got == ("ValidationException", "airflow-serverless is not a supported service for a target."), (
        f"PutTargets naming the workflow answered {got!r}")
    listed = _targets(events, rule, bus)
    assert listed == [], f"the refused target is listed on the rule: {listed!r}"

    # The legal neighbour: the same rule takes a target of a service a Classic rule supports.
    accepted = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": "queue", "Arn": queue_arn}])
    assert accepted["FailedEntryCount"] == 0, f"PutTargets refused the queue: {accepted['FailedEntries']!r}"
    deadline = time.monotonic() + 30.0
    while (arns := sorted(t["Arn"] for t in _targets(events, rule, bus))) != [queue_arn]:
        assert time.monotonic() < deadline, f"rule lists targets {arns!r}, expected only the queue"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
