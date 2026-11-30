"""create-workflow-log-group-name-outside-logs-grammar-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "create-workflow-log-group-name-outside-logs-grammar-rejected"
GROUP = "cross-service"
SERVICES = ["logs", "mwaa-serverless"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateWorkflow refuses a LoggingConfiguration.LogGroupName holding a colon, which CloudWatch
    Logs also refuses as a group name; the dash-spelled neighbour Logs accepts is accepted too.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_CreateLogGroup.html
    """
    logs = ctx.client("logs")
    flows = ctx.client("mwaa-serverless")

    stem = ctx.unique_name("sim2real-xsvc-mwaas-lg")
    bad_group = f"{stem}:out"
    good_group = f"{stem}-out"

    code, msg = _error(lambda: logs.create_log_group(logGroupName=bad_group, tags={"sim2real": CHECK}))
    assert code == "InvalidParameterException", f"CreateLogGroup with a colon: code {code!r}, msg {msg!r}"
    expected = (
        "1 validation error detected: Value at 'logGroupName' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\.\\-_/#A-Za-z0-9]+"
    )
    assert msg == expected, f"CreateLogGroup refusal message {msg!r}"

    logs.create_log_group(logGroupName=good_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=good_group), "ResourceNotFoundException"))

    bucket = _make_bucket(ctx)
    dag_key = "flows/noop.yaml"
    ctx.client("s3").put_object(Bucket=bucket, Key=dag_key, Body=_dag().encode("utf-8"))
    role_arn = _make_role(ctx, bucket)
    definition = {"Bucket": bucket, "ObjectKey": dag_key}

    refused_name = ctx.unique_name("sim2real-xsvc-mwaas-bad-")
    code, msg = _error(
        lambda: _create(ctx, flows, refused_name, definition, role_arn, bad_group),
        on_success=lambda r: ctx.on_cleanup(lambda a=r["WorkflowArn"]: _delete_workflow(flows, a)),
    )
    assert code == "ValidationException", f"expected ValidationException, got {code!r}: {msg!r}"
    assert msg == "Invalid logGroupName or KmsKeyId", f"refusal message {msg!r}"

    accepted_name = ctx.unique_name("sim2real-xsvc-mwaas-ok-")
    arn = _create(ctx, flows, accepted_name, definition, role_arn, good_group)["WorkflowArn"]
    ctx.on_cleanup(lambda a=arn: _delete_workflow(flows, a))
    arn_shape = rf"arn:aws:airflow-serverless:{ctx.region}:{ctx.account}:workflow/{re.escape(accepted_name)}-[a-zA-Z0-9]{{10}}"
    assert re.fullmatch(arn_shape, arn), f"WorkflowArn {arn!r} does not match {arn_shape!r}"
    stored = flows.get_workflow(WorkflowArn=arn)["LoggingConfiguration"]["LogGroupName"]
    assert stored == good_group, f"accepted workflow stores LogGroupName {stored!r}, expected {good_group!r}"

    names = set()
    for page in flows.get_paginator("list_workflows").paginate():
        names.update(w["Name"] for w in page["Workflows"])
    assert accepted_name in names, "the accepted workflow is missing from ListWorkflows"
    assert refused_name not in names, "the refused workflow is listed by ListWorkflows"


def _create(ctx, flows, name, definition, role_arn, group):
    # A role created moments ago can be refused until IAM propagates it; bounded retry on that code.
    for attempt in range(8):
        try:
            return flows.create_workflow(
                Name=name,
                DefinitionS3Location=definition,
                RoleArn=role_arn,
                LoggingConfiguration={"LogGroupName": group},
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _error(call, on_success=None):
    """(code, message) of the refusal; an acceptance registers its cleanup and fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    if on_success:
        on_success(result)
    raise AssertionError(f"call was accepted, expected a refusal: {result!r}")


def _dag():
    return (
        "noop_flow:\n"
        '  start_date: "2024-01-01"\n'
        "  schedule: null\n"
        "  tasks:\n"
        "    only_step:\n"
        "      operator: airflow.providers.standard.operators.bash.BashOperator\n"
        '      bash_command: "true"\n'
    )


def _make_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-mwaas-src-").lower()[:63].rstrip("-")
    params = {}
    # A LocationConstraint is refused for us-east-1, S3's default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **params)

    def _drop():
        keys = [{"Key": o["Key"]} for o in s3.list_objects_v2(Bucket=name).get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, bucket):
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-mwaas-def-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "airflow-serverless.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="definition-read", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="definition-read"), "NoSuchEntity")
    )
    return arn


def _delete_workflow(flows, arn):
    try:
        flows.delete_workflow(WorkflowArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 120
    while True:
        try:
            flows.get_workflow(WorkflowArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("workflow still readable 120 s after DeleteWorkflow")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
