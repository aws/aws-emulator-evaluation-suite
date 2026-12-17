"""role-backed-targets-without-role-arn-rejected-and-rule-keeps-no-target."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-backed-targets-without-role-arn-rejected-and-rule-keeps-no-target"
GROUP = "targets"
SERVICES = ["events"]

_PATTERN = json.dumps({"source": ["com.example.billing"], "detail-type": ["InvoiceIssued"]})


def _refused(fn):
    """``(code, message, http status)`` of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"PutTargets without RoleArn was expected to be refused, got {result!r}")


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


def _stored(events, rule: str) -> dict:
    """The rule's targets by Id, across every page."""
    pages = events.get_paginator("list_targets_by_rule").paginate(Rule=rule)
    return {t["Id"]: t for page in pages for t in page["Targets"]}


def _converge(ctx, events, rule: str, want: set) -> dict:
    """Poll until the rule's target Ids equal ``want``; raise naming the last Ids seen."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(15.0, min(60.0, (left or 60.0) - 30.0))
    while True:
        seen = _stored(events, rule)
        if set(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"rule target Ids are {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(1)


def _clear(events, rule: str) -> None:
    ids = sorted(_stored(events, rule))
    if ids:
        out = events.remove_targets(Rule=rule, Ids=ids)
        assert out["FailedEntryCount"] == 0, f"RemoveTargets failed: {out['FailedEntries']!r}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Firehose stream, Batch job queue, Redshift cluster, SageMaker pipeline or Run Command target
    sent without RoleArn is refused ('RoleArn is required for target <arn>.') and never stored, while
    the same target with the rule's own role is accepted and listed with that role.
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    region, account = ctx.region, ctx.account

    stream_arn = f"arn:aws:firehose:{region}:{account}:deliverystream/{ctx.unique_name('sim2real-ds-')}"
    queue_arn = f"arn:aws:batch:{region}:{account}:job-queue/{ctx.unique_name('sim2real-jq-')}"
    cluster_arn = f"arn:aws:redshift:{region}:{account}:cluster:{ctx.unique_name('sim2real-rs-')}"
    pipeline_arn = f"arn:aws:sagemaker:{region}:{account}:pipeline/{ctx.unique_name('sim2real-pl-')}"
    document_arn = f"arn:aws:ssm:{region}:{account}:document/{ctx.unique_name('sim2real-doc-')}"

    role = ctx.unique_name("sim2real-evt-invoke-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role, PolicyName="deliver",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["firehose:PutRecord", "firehose:PutRecordBatch"],
                 "Resource": stream_arn},
                {"Effect": "Allow", "Action": "batch:SubmitJob", "Resource": "*"},
                {"Effect": "Allow", "Action": ["redshift-data:ExecuteStatement",
                                               "redshift:GetClusterCredentials"],
                 "Resource": "*"},
                {"Effect": "Allow", "Action": "sagemaker:StartPipelineExecution",
                 "Resource": pipeline_arn},
                {"Effect": "Allow", "Action": "ssm:SendCommand", "Resource": "*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"), "NoSuchEntity"))

    rule = ctx.unique_name("sim2real-evt-norole-")
    rule_arn = events.put_rule(
        Name=rule, EventPattern=_PATTERN, State="DISABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _clear(events, rule), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:events:{region}:{account}:rule/{re.escape(rule)}",
                        rule_arn), f"PutRule returned an ARN of unexpected shape: {rule_arn!r}"
    assert events.describe_rule(Name=rule)["State"] == "DISABLED", "the rule is not DISABLED"

    without_role = [
        {"Id": "stream", "Arn": stream_arn},
        {"Id": "jobs", "Arn": queue_arn,
         "BatchParameters": {"JobDefinition": ctx.unique_name("sim2real-jd-"),
                             "JobName": "invoice-export"}},
        {"Id": "warehouse", "Arn": cluster_arn,
         "RedshiftDataParameters": {"Database": "dev", "DbUser": "loader",
                                    "Sql": "select 1"}},
        {"Id": "pipeline", "Arn": pipeline_arn,
         "SageMakerPipelineParameters": {"PipelineParameterList": [
             {"Name": "Mode", "Value": "batch"}]}},
        {"Id": "command", "Arn": document_arn,
         "RunCommandParameters": {"RunCommandTargets": [
             {"Key": "tag:Stage", "Values": ["sandbox"]}]}},
    ]

    for target in without_role:
        got = _refused(lambda t=target: events.put_targets(Rule=rule, Targets=[t]))
        want = ("ValidationException", f"RoleArn is required for target {target['Arn']}.", 400)
        assert got == want, f"target {target['Id']!r} without RoleArn: expected {want!r}, got {got!r}"

    listed = _stored(events, rule)
    assert listed == {}, f"refused targets were stored on the rule: {sorted(listed)!r}"

    accepted: set = set()
    for target in without_role:
        out = events.put_targets(Rule=rule, Targets=[{**target, "RoleArn": role_arn}])
        assert out["FailedEntryCount"] == 0 and not out.get("FailedEntries"), (
            f"target {target['Id']!r} with RoleArn was not accepted: {out!r}"
        )
        accepted.add(target["Id"])

    final = _converge(ctx, events, rule, accepted)
    for target in without_role:
        kept = final[target["Id"]]
        assert kept["Arn"] == target["Arn"] and kept.get("RoleArn") == role_arn, (
            f"target {target['Id']!r} was stored with Arn/RoleArn other than sent: {kept!r}"
        )
    assert final["command"]["RunCommandParameters"] == without_role[4]["RunCommandParameters"], (
        f"Run Command targets were not kept as sent: {final['command'].get('RunCommandParameters')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
