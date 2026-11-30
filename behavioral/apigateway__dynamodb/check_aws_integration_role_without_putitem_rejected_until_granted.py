"""aws-integration-role-without-putitem-rejected-until-granted."""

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

CHECK = "aws-integration-role-without-putitem-rejected-until-granted"
GROUP = "integration-permissions"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "live"
_TAG = {"sim2real": "apigw-ddb-role-grant"}


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _make_table(ctx, ddb):
    name = ctx.unique_name("sim2real-xsvc-grant-tbl-")
    ddb.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )

    def _drop():
        ddb.delete_table(TableName=name)
        ddb.get_waiter("table_not_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
        )

    ctx.on_cleanup(_guarded(_drop, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    desc = ddb.describe_table(TableName=name)["Table"]
    assert desc["TableStatus"] == "ACTIVE", f"table status {desc['TableStatus']!r}, expected ACTIVE"
    return name, desc["TableArn"]


def _make_gateway_role(ctx, iam):
    """A role API Gateway may assume, created with no permission at all."""
    name = ctx.unique_name("sim2real-xsvc-grant-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "apigateway.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_guarded(_drop, "NoSuchEntity"))
    return name, arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_post(ctx, url, payload):
    """One SigV4-signed POST to the stage; returns (status, body text)."""
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    data = json.dumps(payload).encode()
    req = AWSRequest(method="POST", url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=data, method="POST", headers=dict(req.headers))
    # A new API's host can fail to resolve at first; such a request reaches nothing.
    for attempt in range(8):
        try:
            with urllib.request.urlopen(raw, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")
        except urllib.error.URLError as exc:
            reason = exc.reason
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    return None, f"transport error: {reason}"


def _post_until(ctx, url, payload, done, what, budget_s=150.0):
    """POST until ``done(status, text)`` holds; waits out role and policy propagation."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status, text = _signed_post(ctx, url, payload)
        if done(status, text):
            return status, text
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what}: last answer {status} {text[:200]!r} after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DynamoDB PutItem integration whose role lacks dynamodb:PutItem is refused at the stage
    and writes nothing; granting exactly that action makes the identical request store the item.
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    agw = ctx.client("apigateway")

    table, table_arn = _make_table(ctx, ddb)
    role_name, role_arn = _make_gateway_role(ctx, iam)

    api_id = agw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-grant-api-"),
        description="sim2real PutItem role grant",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_guarded(lambda: agw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(
        r["id"] for r in agw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    res = agw.create_resource(restApiId=api_id, parentId=root, pathPart="records")["id"]
    agw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM"
    )
    template = json.dumps(
        {
            "TableName": table,
            "Item": {
                "pk": {"S": "$input.path('$.key')"},
                "colour": {"S": "$input.path('$.colour')"},
            },
        }
    )
    agw.put_integration(
        restApiId=api_id,
        resourceId=res,
        httpMethod="POST",
        type="AWS",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
        credentials=role_arn,
        passthroughBehavior="NEVER",
        requestTemplates={"application/json": template},
    )
    for code in ("200", "400"):
        agw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode=code
        )
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=res,
        httpMethod="POST",
        statusCode="200",
        selectionPattern="",
        responseTemplates={"application/json": '{"stored": true}'},
    )
    agw.put_integration_response(
        restApiId=api_id,
        resourceId=res,
        httpMethod="POST",
        statusCode="400",
        selectionPattern=r"4\d{2}",
        responseTemplates={"application/json": "{\"refused\": \"$input.path('$.__type')\"}"},
    )
    agw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/records"

    denied_key = ctx.unique_name("denied-")
    status, text = _post_until(
        ctx,
        url,
        {"key": denied_key, "colour": "red"},
        # A role session DynamoDB does not recognise yet is propagation, not the verdict.
        lambda s, t: s == 200 or (s == 400 and "UnrecognizedClientException" not in t),
        "the stage never answered with the backend's own verdict",
    )
    assert status == 400, f"a role without dynamodb:PutItem must be refused, got {status}: {text!r}"
    assert json.loads(text) == {"refused": "com.amazon.coral.service#AccessDeniedException"}, (
        f"the refusal body must carry DynamoDB's AccessDeniedException type, got {text!r}"
    )
    absent = ddb.get_item(TableName=table, Key={"pk": {"S": denied_key}}, ConsistentRead=True)
    assert "Item" not in absent, f"the refused request wrote an item: {absent.get('Item')!r}"

    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="put-only",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}
                ],
            }
        ),
    )
    granted_key = ctx.unique_name("granted-")
    status, text = _post_until(
        ctx,
        url,
        {"key": granted_key, "colour": "teal"},
        lambda s, t: s == 200,
        "granting dynamodb:PutItem never let the request through",
    )
    assert json.loads(text) == {"stored": True}, f"success body was {text!r}"
    stored = ddb.get_item(TableName=table, Key={"pk": {"S": granted_key}}, ConsistentRead=True)
    assert stored.get("Item") == {"pk": {"S": granted_key}, "colour": {"S": "teal"}}, (
        f"the granted request must store the mapped item, table holds {stored.get('Item')!r}"
    )
    still_absent = ddb.get_item(
        TableName=table, Key={"pk": {"S": denied_key}}, ConsistentRead=True
    )
    assert "Item" not in still_absent, (
        f"the refused key appeared after the grant: {still_absent.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
