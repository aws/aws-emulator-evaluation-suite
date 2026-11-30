"""rest-api-dynamodb-putitem-credentials-role-not-trusting-apigateway-rejected."""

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

CHECK = "rest-api-dynamodb-putitem-credentials-role-not-trusting-apigateway-rejected"
GROUP = "integrations"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "items"
_POLICY = "write-items"


def _gone_ok(undo, *codes):
    """A teardown calling ``undo``; only the listed not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _delete_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and retries."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _delete_table(ddb, table):
    _gone_ok(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException")()
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


def _drop_role(iam, role):
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
        lambda: iam.delete_role(RoleName=role),
    ):
        _gone_ok(undo, "NoSuchEntity")()


def _trust(service):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _left(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 40.0))


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_post(ctx, url, payload):
    """One SigV4-signed JSON POST to execute-api; (status, text), status None on a socket error."""
    frozen = ctx.client("dynamodb")._request_signer._credentials.get_frozen_credentials()
    body = json.dumps(payload).encode()
    req = AWSRequest(
        method="POST", url=url, data=body, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    outgoing = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _put_until_stored(ctx, ddb, table, url, item_id, what):
    """POST until the item is readable in the table: IAM role changes take seconds to apply."""
    deadline = time.monotonic() + _left(ctx, 150.0)
    while True:
        status, text = _signed_post(ctx, url, {"id": item_id})
        if status == 200 and _stored(ddb, table, item_id) is not None:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: last answer {status!r} {text[:300]!r}")
        time.sleep(2)


def _stored(ddb, table, item_id):
    return ddb.get_item(TableName=table, Key={"pk": {"S": item_id}}, ConsistentRead=True).get(
        "Item"
    )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An AWS integration to DynamoDB PutItem whose credentials role does not trust
    apigateway.amazonaws.com fails with a 500 and writes nothing; trusting the service fixes it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-dynamodb.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    apigw = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-trustput-")
    table_arn = ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    grant = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}],
        }
    )
    roles = {}
    for label, principal in (("ok", "apigateway.amazonaws.com"), ("off", "lambda.amazonaws.com")):
        name = ctx.unique_name(f"sim2real-xsvc-trustput-{label}-")
        roles[label] = (
            name,
            iam.create_role(
                RoleName=name,
                AssumeRolePolicyDocument=_trust(principal),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["Role"]["Arn"],
        )
        ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
        iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=grant)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-trustput-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    template = json.dumps(
        {
            "TableName": table,
            "Item": {"pk": {"S": "$input.path('$.id')"}, "via": {"S": "$context.resourcePath"}},
        }
    )
    for label, (_, arn) in roles.items():
        res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=label)["id"]
        apigw.put_method(
            restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="AWS_IAM"
        )
        apigw.put_integration(
            restApiId=api_id,
            resourceId=res,
            httpMethod="POST",
            type="AWS",
            integrationHttpMethod="POST",
            uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
            credentials=arn,
            requestTemplates={"application/json": template},
            passthroughBehavior="NEVER",
        )
        apigw.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200"
        )
        apigw.put_integration_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200",
            selectionPattern="",
        )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    control_id = ctx.unique_name("sim2real-ok-")
    _put_until_stored(ctx, ddb, table, f"{base}/ok", control_id, "the trusted role never wrote")
    assert _stored(ddb, table, control_id)["via"] == {"S": "/ok"}, (
        f"the control item must record its route, got {_stored(ddb, table, control_id)!r}"
    )

    refused_id = ctx.unique_name("sim2real-off-")
    status, text = _signed_post(ctx, f"{base}/off", {"id": refused_id})
    try:
        refused = json.loads(text)
    except ValueError:
        refused = text
    assert (status, refused) == (500, {"message": "Internal server error"}), (
        f"a role API Gateway cannot assume must fail the call, got {status!r} {text[:300]!r}"
    )
    assert _stored(ddb, table, refused_id) is None, (
        f"the refused call wrote {_stored(ddb, table, refused_id)!r}"
    )

    iam.update_assume_role_policy(
        RoleName=roles["off"][0], PolicyDocument=_trust("apigateway.amazonaws.com")
    )
    restored_id = ctx.unique_name("sim2real-fixed-")
    _put_until_stored(
        ctx, ddb, table, f"{base}/off", restored_id,
        "the role never wrote once it trusted apigateway.amazonaws.com",
    )
    assert _stored(ddb, table, restored_id)["via"] == {"S": "/off"}, (
        f"the restored item must record its route, got {_stored(ddb, table, restored_id)!r}"
    )
    assert _stored(ddb, table, refused_id) is None, (
        f"the earlier refused call must stay unwritten, found {_stored(ddb, table, refused_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
