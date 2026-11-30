"""rest-putitem-condition-failure-surfaces-as-mapped-409-rejected."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-putitem-condition-failure-surfaces-as-mapped-409-rejected"

GROUP = "integrations"

SERVICES = ["apigateway", "dynamodb"]

_STAGE = "live"


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API AWS integration writing DynamoDB with attribute_not_exists refuses a second
    POST of an existing id: the 400 from PutItem is mapped to 409 with DynamoDB's error body, and
    the stored item keeps the first writer's value while a new id still writes.
    """
    ddb = ctx.client("dynamodb")
    apigw = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-claims-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role_arn = _gateway_role(ctx, {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
    })

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-claimsapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    claims = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="claims")["id"]
    apigw.put_method(restApiId=api_id, resourceId=claims, httpMethod="POST",
                     authorizationType="AWS_IAM")
    template = json.dumps({
        "TableName": table,
        "Item": {
            "pk": {"S": "$input.path('$.id')"},
            "holder": {"S": "$input.path('$.holder')"},
        },
        "ConditionExpression": "attribute_not_exists(pk)",
    })
    apigw.put_integration(
        restApiId=api_id,
        resourceId=claims,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
        credentials=role_arn,
        requestTemplates={"application/json": template},
        passthroughBehavior="NEVER",
    )
    for code in ("200", "409"):
        apigw.put_method_response(restApiId=api_id, resourceId=claims, httpMethod="POST",
                                  statusCode=code)
    apigw.put_integration_response(
        restApiId=api_id, resourceId=claims, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"claimed": true}'},
    )
    # For an AWS integration the selection pattern is matched against the backend's HTTP status.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=claims, httpMethod="POST", statusCode="409",
        selectionPattern="400",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/claims"

    first = json.dumps({"id": "seat-12", "holder": "Jane Doe"})
    status, text = _post_until_served(ctx, url, first)
    assert (status, text) == (200, '{"claimed": true}'), (
        f"the first claim answered {status}: {text[:300]!r}"
    )

    second = json.dumps({"id": "seat-12", "holder": "John Doe"})
    status, text = _signed_post(ctx, url, second)
    assert status == 409, f"a second claim of the same id answered {status}: {text[:300]!r}"
    refusal = json.loads(text)
    assert (refusal.get("__type"), refusal.get("message")) == (
        "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
        "The conditional request failed",
    ), f"the mapped refusal body was {refusal!r}"

    neighbour = json.dumps({"id": "seat-13", "holder": "John Doe"})
    status, text = _signed_post(ctx, url, neighbour)
    assert status == 200, f"a claim of a fresh id answered {status}: {text[:300]!r}"

    held = {
        item["pk"]["S"]: item["holder"]["S"]
        for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True)
        for item in page["Items"]
    }
    assert held == {"seat-12": "Jane Doe", "seat-13": "John Doe"}, (
        f"the table holds {held!r} after the refused overwrite"
    )


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _drop_table(ddb, table: str) -> None:
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _gateway_role(ctx, policy: dict) -> str:
    """A role API Gateway assumes for the integration, holding ``policy`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="write", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write"),
                  "NoSuchEntity")
    )
    return arn


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_post(ctx, url: str, body: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="POST", url=url, data=body.encode(),
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=body.encode(), method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _post_until_served(ctx, url: str, body: str) -> tuple[int, str]:
    """POST until the stage serves: deployment propagation and the new role becoming assumable."""
    status, text = 0, ""
    for attempt in range(8):
        try:
            status, text = _signed_post(ctx, url, body)
        except urllib.error.URLError:
            status, text = 0, "connection not yet accepted"
        # 403 and 404 come from a stage still propagating; an unassumable role answers 500, and
        # a role whose policy is not yet effective gets DynamoDB's AccessDenied, mapped to 409.
        settling = status in (0, 403, 404, 500) or (status == 409 and "AccessDenied" in text)
        if not settling:
            return status, text
        time.sleep(min(3 * (attempt + 1), 15))
    return status, text


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
