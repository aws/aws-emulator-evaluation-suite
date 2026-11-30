"""conditional-put-through-stage-rejected-as-mapped-409-item-kept."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "conditional-put-through-stage-rejected-as-mapped-409-item-kept"
GROUP = "service-integration"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "notes"

_GATEWAY_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


# Error types a service answers while a newly created role's credentials or grant propagate.
_SETTLING = ("AccessDenied", "UnrecognizedClientException", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(TableName=name,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _post(ctx, url: str, payload: dict):
    """A JSON POST signed for execute-api with the caller's own keys: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = json.dumps(payload)
    headers = {"Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=data, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.post(url, data=data, headers=dict(req.headers.items()), timeout=30,
                         verify=ctx.http_verify)
    return resp.status_code, resp.text


def _send(ctx, url: str, payload: dict, *, startup: bool = False):
    """POST through the stage, waiting out propagation of the new stage and the integration role:
    until both settle the host may not resolve yet, and a call can answer 403/404 (stage), 500
    (role not assumable) or a refusal of the role's credentials or grant."""
    status, body = None, ""
    for attempt in range(10):
        try:
            status, body = _post(ctx, url, payload)
        except requests.exceptions.ConnectionError as exc:
            if not startup:
                raise
            status, body = None, f"connection failed: {exc}"
        settling = (status is None or status == 500 or any(t in body for t in _SETTLING)
                    or (startup and status in (403, 404)))
        if not settling:
            return status, body
        time.sleep(min(2 ** attempt, 30))
    return status, body


def _note(ddb, table: str, key: str):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
    return None if item is None else item["note"]["S"]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage whose DynamoDB PutItem integration carries attribute_not_exists(pk) refuses a second
    write of one key: the 400 maps to 409 with the service's error type and message, and the stored
    note keeps its first value while a fresh key in the same request shape is written."""
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    ag = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-notes-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    role = ctx.unique_name("sim2real-xsvc-ddbput-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_GATEWAY_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-only"),
                             "NoSuchEntity"))

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-cond-"), description="sim2real conditional put",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    notes = ag.create_resource(restApiId=api_id, parentId=root, pathPart="notes")["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=notes, pathPart="{key}")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.key": True})
    template = (
        '{"TableName": "' + table + '", '
        '"Item": {"pk": {"S": "$input.params(\'key\')"}, '
        '"note": {"S": "$util.escapeJavaScript($input.path(\'$.note\'))"}}, '
        '"ConditionExpression": "attribute_not_exists(pk)"}'
    )
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
        requestTemplates={"application/json": template}, passthroughBehavior="NEVER",
    )
    for code in ("200", "409"):
        ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                               statusCode=code)
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"stored": "$input.params(\'key\')"}'},
    )
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="409",
        selectionPattern="400",
        responseTemplates={"application/json":
                           '{"type": "$input.path(\'$.__type\')", '
                           '"message": "$input.path(\'$.message\')"}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/notes"

    status, body = _send(ctx, f"{base}/alpha", {"note": "first"}, startup=True)
    assert status == 200, f"the first write of key alpha answered {status}: {body[:300]!r}"
    assert json.loads(body) == {"stored": "alpha"}, f"the 200 mapping rendered {body[:300]!r}"
    assert _note(ddb, table, "alpha") == "first", (
        f"after the first write the table holds {_note(ddb, table, 'alpha')!r} for alpha"
    )

    status, body = _send(ctx, f"{base}/alpha", {"note": "second"})
    assert status == 409, f"a second write of key alpha answered {status}: {body[:300]!r}"
    got = json.loads(body)
    assert (got["type"], got["message"]) == (
        "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
        "The conditional request failed",
    ), f"the 409 mapping rendered {got!r}"
    assert _note(ddb, table, "alpha") == "first", (
        f"the refused write changed alpha's note to {_note(ddb, table, 'alpha')!r}"
    )

    status, body = _send(ctx, f"{base}/beta", {"note": "second"})
    assert status == 200, f"the same body for the unused key beta answered {status}: {body[:300]!r}"
    assert _note(ddb, table, "beta") == "second", (
        f"key beta holds {_note(ddb, table, 'beta')!r} after its write"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
