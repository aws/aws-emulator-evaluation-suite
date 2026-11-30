"""rest-vtl-query-orders-by-sort-key-per-querystring."""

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

CHECK = "rest-vtl-query-orders-by-sort-key-per-querystring"

GROUP = "integrations"

SERVICES = ["apigateway", "dynamodb"]

_STAGE = "v1"

# Written out of sort-key order, so a store that returns insertion order is caught.
_ROWS = [("0030", "wash"), ("0010", "sort"), ("0040", "fold"), ("0020", "dry")]

_RESPONSE = (
    "#set($items = $input.path('$.Items'))\n"
    '{"steps": [#foreach($i in $items)"$i.step.S"#if($foreach.hasNext),#end#end], '
    '"count": $input.path(\'$.Count\')}'
)


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API GET runs a DynamoDB Query built by a VTL template from the path and querystring:
    items come back in ascending sort-key order, reversed for order=desc, and an unknown partition
    yields an empty list, all reshaped by the response template.
    """
    ddb = ctx.client("dynamodb")
    apigw = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-steps-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    for sk, step in _ROWS:
        ddb.put_item(TableName=table,
                     Item={"pk": {"S": "laundry"}, "sk": {"S": sk}, "step": {"S": step}})

    role_arn = _gateway_role(ctx, {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:Query", "Resource": table_arn}],
    })

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-stepsapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    lists = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="lists")["id"]
    one = apigw.create_resource(restApiId=api_id, parentId=lists, pathPart="{name}")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=one, httpMethod="GET", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.name": True,
                           "method.request.querystring.order": False},
    )
    request = (
        "#set($forward = $input.params('order') != 'desc')\n"
        + json.dumps({
            "TableName": table,
            "KeyConditionExpression": "pk = :p",
            "ExpressionAttributeValues": {":p": {"S": "$input.params('name')"}},
            "ConsistentRead": True,
        })[:-1]
        + ', "ScanIndexForward": $forward}'
    )
    apigw.put_integration(
        restApiId=api_id,
        resourceId=one,
        httpMethod="GET",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/Query",
        credentials=role_arn,
        requestTemplates={"application/json": request},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for code in ("200", "400"):
        apigw.put_method_response(restApiId=api_id, resourceId=one, httpMethod="GET",
                                  statusCode=code)
    apigw.put_integration_response(
        restApiId=api_id, resourceId=one, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _RESPONSE},
    )
    # A refused Query passes through untouched instead of running the success template.
    apigw.put_integration_response(
        restApiId=api_id, resourceId=one, httpMethod="GET", statusCode="400",
        selectionPattern="400",
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/lists"

    ascending = [step for _, step in sorted(_ROWS)]
    status, text = _get_until_served(ctx, f"{base}/laundry")
    assert status == 200, f"GET with no order answered {status}: {text[:300]!r}"
    assert json.loads(text) == {"steps": ascending, "count": len(_ROWS)}, (
        f"the default query answered {text[:300]!r}, expected steps {ascending!r}"
    )

    status, text = _signed_get(ctx, f"{base}/laundry?order=desc")
    assert status == 200, f"GET with order=desc answered {status}: {text[:300]!r}"
    assert json.loads(text) == {"steps": ascending[::-1], "count": len(_ROWS)}, (
        f"the descending query answered {text[:300]!r}, expected steps {ascending[::-1]!r}"
    )

    status, text = _signed_get(ctx, f"{base}/ironing")
    assert status == 200, f"GET of an empty partition answered {status}: {text[:300]!r}"
    assert json.loads(text) == {"steps": [], "count": 0}, (
        f"an empty partition answered {text[:300]!r}"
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
    iam.put_role_policy(RoleName=name, PolicyName="query", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="query"),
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


def _signed_get(ctx, url: str) -> tuple[int, str]:
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, method="GET", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _get_until_served(ctx, url: str) -> tuple[int, str]:
    """GET until the stage serves the query with the new role's permission in effect."""
    status, text = 0, ""
    for attempt in range(8):
        try:
            status, text = _signed_get(ctx, url)
        except urllib.error.URLError:
            status, text = 0, "connection not yet accepted"
        # 403 and 404 come from a stage still propagating; an unassumable role answers 500, and
        # a role whose policy is not yet effective surfaces DynamoDB's AccessDenied body.
        settling = status in (0, 403, 404, 500) or (status == 400 and "AccessDenied" in text)
        if not settling:
            return status, text
        time.sleep(min(3 * (attempt + 1), 15))
    return status, text


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
