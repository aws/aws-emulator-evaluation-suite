"""sam-api-include-of-absent-s3-key-change-set-execute-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-api-include-of-absent-s3-key-change-set-execute-rejected"
GROUP = "transform"
SERVICES = ["apigateway", "cloudformation"]

_PRESENT = "present.yml"
_ABSENT = "absent.yml"
_INCLUDE_FAILURE = r"Transform AWS::Include failed with: .*\bS3 key \[<key>\] does not exist\b.*"
_SNIPPET = """openapi: 3.0.1
info:
  title: probe
  version: '1'
paths:
  /probe:
    get:
      security:
        - iam: []
      responses:
        '200':
          description: ok
      x-amazon-apigateway-integration:
        type: mock
        requestTemplates:
          application/json: '{"statusCode": 200}'
        responses:
          default:
            statusCode: '200'
components:
  securitySchemes:
    iam:
      type: apiKey
      name: Authorization
      in: header
      x-amazon-apigateway-authtype: awsSigv4
"""


def _sam(api_name: str, location: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": "AWS::Serverless-2016-10-31",
        "Resources": {"ProbeApi": {"Type": "AWS::Serverless::Api", "Properties": {
            "Name": api_name, "StageName": "live", "EndpointConfiguration": "REGIONAL",
            "DefinitionBody": {"Fn::Transform": {"Name": "AWS::Include",
                                                 "Parameters": {"Location": location}}}}}},
    })


def _seconds(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _remove(cf, stack_id: str, budget_s: float) -> None:
    """Delete a stack that holds only a change set and require DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > stop:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=_PRESENT)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _stack_settles(ctx, cf, stack_id: str) -> str:
    """Poll a stack until a terminal create status; REVIEW_IN_PROGRESS is not terminal."""
    stop = time.monotonic() + _seconds(ctx, 300.0)
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r}")
        time.sleep(2)


def _change_set(ctx, cf, stack: str, body: str) -> dict:
    """CREATE a change set for ``stack`` (its delete registered first) and poll it to an end."""
    holder = {}
    ctx.on_cleanup(lambda: "id" in holder and _remove(cf, holder["id"], _seconds(ctx, 120.0)))
    made = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    holder["id"] = made["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        holder["id"]), "StackId is not a stack ARN of this Region and account"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        made["Id"]), "change set Id is not a change set ARN of this Region and account"
    stop = time.monotonic() + _seconds(ctx, 120.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=made["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > stop:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Include of an absent key in the check's own bucket fails the SAM change set.

    ExecuteChangeSet then refuses it and no RestApi is made, while the same template including the
    present key yields a change set that executes and makes a RestApi listed by GetRestApis.
    """
    cf = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-inclneg-")
    region_cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **region_cfg)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_PRESENT, Body=_SNIPPET.encode())

    good_api = ctx.unique_name("sim2real-inclneg-okapi-")
    good = _change_set(ctx, cf, ctx.unique_name("sim2real-inclneg-ok-"),
                       _sam(good_api, f"s3://{bucket}/{_PRESENT}"))
    assert (good["Status"], good["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"control change set {good['Status']!r}/{good['ExecutionStatus']!r}: "
        f"{good.get('StatusReason')!r}"
    )
    cf.execute_change_set(ChangeSetName=good["ChangeSetId"])
    settled = _stack_settles(ctx, cf, good["StackId"])
    assert settled == "CREATE_COMPLETE", f"control stack ended at {settled!r}"
    physical = cf.describe_stack_resource(
        StackName=good["StackId"], LogicalResourceId="ProbeApi",
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"[a-z0-9]{10}", physical), "control RestApi id is not a RestApi id"

    bad_api = ctx.unique_name("sim2real-inclneg-badapi-")
    bad = _change_set(ctx, cf, ctx.unique_name("sim2real-inclneg-bad-"),
                      _sam(bad_api, f"s3://{bucket}/{_ABSENT}"))
    assert (bad["Status"], bad["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"absent-key change set {bad['Status']!r}/{bad['ExecutionStatus']!r}"
    )
    reason = bad.get("StatusReason") or ""
    masked = reason.replace(bucket, "<bucket>").replace(_ABSENT, "<key>")
    assert re.fullmatch(_INCLUDE_FAILURE, masked), (
        f"absent-key change set reason {masked!r} does not name the S3 include failure"
    )
    assert not bad.get("Changes"), f"failed change set lists changes {bad.get('Changes')!r}"

    try:
        ran = cf.execute_change_set(ChangeSetName=bad["ChangeSetId"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"],
               exc.response["Error"]["Message"].replace(ctx.account, "<account>"))
    else:
        raise AssertionError(f"the FAILED change set was executed: {ran!r}")
    masked_id = bad["ChangeSetId"].replace(ctx.account, "<account>")
    want = ("InvalidChangeSetStatus",
            f"ChangeSet [{masked_id}] cannot be executed in its current status of "
            "[FAILED]")
    assert got == want, f"execute refusal {got!r}, expected {want!r}"

    status = cf.describe_stacks(StackName=bad["StackId"])["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"refused stack reads {status!r}"
    apis = {a["name"]: a["id"] for page in apigw.get_paginator("get_rest_apis").paginate()
            for a in page["items"]}
    assert apis.get(good_api) == physical, "the control RestApi is not listed under its stack id"
    assert bad_api not in apis, "a RestApi exists for the refused change set"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
