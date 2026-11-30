"""aws-integration-conditional-put-on-existing-key-rejected."""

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

CHECK = "aws-integration-conditional-put-on-existing-key-rejected"
GROUP = "integration-conditions"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "v1"
_LABEL = {"sim2real": "apigw-ddb-conditional-put"}


def _tolerate_gone(undo, *gone_codes):
    def _call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _call


def _verify_ctx(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url, doc):
    """A SigV4-signed JSON POST; returns (status, parsed body or raw text)."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    body = json.dumps(doc).encode()
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(signed.headers))
    # A new API's host can fail to resolve at first; such a request reaches nothing.
    status, text = None, ""
    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=30, context=_verify_ctx(ctx.http_verify)) as r:
                status, text = r.status, r.read().decode("utf-8", "replace")
            break
        except urllib.error.HTTPError as exc:
            status, text = exc.code, exc.read().decode("utf-8", "replace")
            break
        except urllib.error.URLError as exc:
            text = f"transport error: {exc.reason}"
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PutItem integration whose template adds attribute_not_exists(pk) stores a new key, then
    surfaces ConditionalCheckFailedException for the same key and leaves the stored item intact.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    agw = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-cond-tbl-")
    ddb.create_table(
        TableName=table,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )

    def _drop_table():
        ddb.delete_table(TableName=table)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
        )

    ctx.on_cleanup(_tolerate_gone(_drop_table, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-xsvc-cond-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "apigateway.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]

    def _drop_role():
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_tolerate_gone(_drop_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="conditional-put",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}
                ],
            }
        ),
    )

    api_id = agw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-cond-api-"),
        description="sim2real conditional PutItem",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_LABEL,
    )["id"]
    ctx.on_cleanup(_tolerate_gone(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(i["id"] for i in agw.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    leaf = agw.create_resource(restApiId=api_id, parentId=root, pathPart="claims")["id"]
    agw.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST", authorizationType="AWS_IAM")
    mapping = json.dumps(
        {
            "TableName": table,
            "Item": {"pk": {"S": "$input.path('$.claim')"}, "owner": {"S": "$input.path('$.owner')"}},
            "ConditionExpression": "attribute_not_exists(pk)",
        }
    )
    agw.put_integration(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": mapping},
    )
    agw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="201")
    agw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="409")
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="POST",
        statusCode="201",
        selectionPattern="",
        responseTemplates={"application/json": '{"claimed": true}'},
    )
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=leaf,
        httpMethod="POST",
        statusCode="409",
        selectionPattern="400",
        responseTemplates={
            "application/json": "{\"type\": \"$input.path('$.__type')\", "
            "\"message\": \"$input.path('$.message')\"}"
        },
    )
    agw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/claims"
    claim = ctx.unique_name("seat-")

    # A fresh role, its sessions and its policy take effect late: retry only through those answers.
    deadline = time.monotonic() + 120.0
    pause = 2.0
    while True:
        status, first = _post(ctx, url, {"claim": claim, "owner": "Jane Doe"})
        propagating = status == 500 or (
            status == 409
            and isinstance(first, dict)
            and first.get("type")
            in (
                "com.amazon.coral.service#AccessDeniedException",
                "com.amazon.coral.service#UnrecognizedClientException",
            )
        )
        if not propagating or time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    assert (status, first) == (201, {"claimed": True}), (
        f"the first claim on a new key must be stored, got {status}: {first!r}"
    )

    status, second = _post(ctx, url, {"claim": claim, "owner": "John Doe"})
    assert status == 409, f"a second claim on the same key must be refused, got {status}: {second!r}"
    assert second == {
        "type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
        "message": "The conditional request failed",
    }, f"the refusal must carry DynamoDB's condition failure, got {second!r}"

    held = ddb.get_item(TableName=table, Key={"pk": {"S": claim}}, ConsistentRead=True)
    assert held.get("Item") == {"pk": {"S": claim}, "owner": {"S": "Jane Doe"}}, (
        f"the refused claim must leave the first owner in place, table holds {held.get('Item')!r}"
    )

    other = ctx.unique_name("seat-")
    status, third = _post(ctx, url, {"claim": other, "owner": "John Doe"})
    assert (status, third) == (201, {"claimed": True}), (
        f"the same request on a different key must be stored, got {status}: {third!r}"
    )
    neighbour = ddb.get_item(TableName=table, Key={"pk": {"S": other}}, ConsistentRead=True)
    assert neighbour.get("Item") == {"pk": {"S": other}, "owner": {"S": "John Doe"}}, (
        f"the neighbouring key must hold its owner, table holds {neighbour.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
