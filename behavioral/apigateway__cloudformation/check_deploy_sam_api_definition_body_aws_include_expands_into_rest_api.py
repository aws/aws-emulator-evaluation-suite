"""deploy-sam-api-definition-body-aws-include-expands-into-rest-api."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-sam-api-definition-body-aws-include-expands-into-rest-api"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_KEY = "openapi.yml"
_DOC = """openapi: 3.0.1
info:
  title: stock
  version: '1.0'
paths:
  /stock:
    get:
      security:
        - sigv4: []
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
    sigv4:
      type: apiKey
      name: Authorization
      in: header
      x-amazon-apigateway-authtype: awsSigv4
"""


def _template(api_name: str, bucket: str) -> str:
    include = {"Fn::Transform": {"Name": "AWS::Include",
                                 "Parameters": {"Location": f"s3://{bucket}/{_KEY}"}}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": "AWS::Serverless-2016-10-31",
        "Resources": {"StockApi": {"Type": "AWS::Serverless::Api", "Properties": {
            "Name": api_name, "StageName": "live", "EndpointConfiguration": "REGIONAL",
            "DefinitionBody": include}}},
    })


def _left(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 90.0)


def _settled(cf, stack_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cf, stack_id: str, budget_s: float) -> None:
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "REVIEW_IN_PROGRESS":
        _settled(cf, stack_id, budget_s)
    cf.delete_stack(StackName=stack_id)
    status = _settled(cf, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _delete_bucket(s3, bucket: str) -> None:
    """Empty and delete the bucket; a bucket or key already gone is the end state."""
    try:
        s3.delete_object(Bucket=bucket, Key=_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _has_key(node, key: str) -> bool:
    if isinstance(node, dict):
        return key in node or any(_has_key(v, key) for v in node.values())
    if isinstance(node, list):
        return any(_has_key(v, key) for v in node)
    return False


def _as_dict(body):
    return json.loads(body) if isinstance(body, str) else body


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A SAM Api whose DefinitionBody is an AWS::Include of the check's own S3 document deploys.

    The RestApi has the included GET /stock with AWS_IAM and a MOCK integration; the Processed
    template holds the expanded Body with no Fn::Transform, while the Original keeps it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/transform-aws-include.html
    """
    cf = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-incl-")
    stack = ctx.unique_name("sim2real-incl-stack-")
    api_name = ctx.unique_name("sim2real-incl-api-")

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": bucket}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_DOC.encode(), ContentType="application/yaml")

    held = {}
    ctx.on_cleanup(lambda: "id" in held and _delete_stack(cf, held["id"], _left(ctx, 120.0)))
    made = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=_template(api_name, bucket), Capabilities=["CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    held["id"] = made["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        held["id"]), "StackId is not a stack ARN of this Region and account"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        made["Id"]), "change set Id is not a change set ARN of this Region and account"
    deadline = time.monotonic() + _left(ctx, 120.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=made["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}: {cs.get('StatusReason')!r}"
    cf.execute_change_set(ChangeSetName=made["Id"])
    status = _settled(cf, held["id"], _left(ctx, 240.0))
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    api_id = cf.describe_stack_resource(StackName=held["id"], LogicalResourceId="StockApi")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"RestApi id {api_id!r}"
    listed = [a["id"] for page in apigw.get_paginator("get_rest_apis").paginate()
              for a in page["items"] if a["name"] == api_name]
    assert listed == [api_id], f"GetRestApis by name lists {listed!r}"
    items = {i["path"]: i for page in apigw.get_paginator("get_resources").paginate(
        restApiId=api_id) for i in page["items"]}
    assert sorted(items) == ["/", "/stock"], f"resources {sorted(items)!r}"
    method = apigw.get_method(restApiId=api_id, resourceId=items["/stock"]["id"],
                              httpMethod="GET")
    got = (method["authorizationType"], method["methodIntegration"]["type"])
    assert got == ("AWS_IAM", "MOCK"), f"GET /stock reads {got!r}"

    processed = _as_dict(cf.get_template(StackName=held["id"],
                                         TemplateStage="Processed")["TemplateBody"])
    rest = processed["Resources"]["StockApi"]
    assert rest["Type"] == "AWS::ApiGateway::RestApi", f"StockApi processed as {rest['Type']!r}"
    body = rest["Properties"]["Body"]
    assert not _has_key(processed, "Fn::Transform"), "the Processed template keeps Fn::Transform"
    assert sorted(body["paths"]) == ["/stock"], f"processed Body paths {sorted(body['paths'])!r}"
    assert body["info"] == {"title": "stock", "version": "1.0"}, f"Body info {body['info']!r}"
    original = _as_dict(cf.get_template(StackName=held["id"],
                                        TemplateStage="Original")["TemplateBody"])
    kept = original["Resources"]["StockApi"]["Properties"]["DefinitionBody"]
    assert kept["Fn::Transform"]["Name"] == "AWS::Include", f"Original DefinitionBody {kept!r}"

    _delete_stack(cf, held["id"], _left(ctx, 120.0))
    try:
        apigw.get_rest_api(restApiId=api_id)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"],
               exc.response["Error"]["Message"].replace(ctx.account, "<account>"))
        assert err == (
            "NotFoundException", f"Invalid API identifier specified <account>:{api_id}"), (
            f"RestApi read after stack delete {err!r}"
        )
    else:
        raise AssertionError("the RestApi still answers after its stack was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
