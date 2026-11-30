"""query-through-stage-lists-items-in-numeric-sort-key-order."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-through-stage-lists-items-in-numeric-sort-key-order"
GROUP = "service-integration"
SERVICES = ["apigateway", "dynamodb"]

# Numeric sort keys whose string order differs from their numeric order.
_SEQS = [10, 2, 33, 7, 100]

_LIST_TEMPLATE = (
    "#set($rows = $input.path('$.Items'))\n"
    '{"count": $input.path(\'$.Count\'), "seqs": ['
    "#foreach($row in $rows)$row.sk.N#if($foreach.hasNext),#end#end"
    "]}"
)


def _discard(undo, *gone_codes):
    """Cleanup callable: undo() may only fail with one of the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(ag, api_id):
    """DeleteRestApi is throttled per account; back off a bounded number of times."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(30, 4 * 2**attempt))


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_table(ddb, table):
    ddb.delete_table(TableName=table)
    ddb.get_waiter("table_not_exists").wait(TableName=table,
                                            WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _signed_get(ctx, url):
    """A SigV4 (execute-api) GET as the run's caller; returns (status, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run exposes no caller keys to sign with"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), verify=ctx.http_verify,
                        timeout=30)
    return resp.status_code, resp.text


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Query integration keyed by a path parameter returns one partition's items in numeric
    sort-key order, reshaped by the response template, and nothing from another partition."""
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-ledger-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                                           {"AttributeName": "sk", "AttributeType": "N"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                                {"AttributeName": "sk", "KeyType": "RANGE"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_discard(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    owner, other = ctx.unique_name("cust-"), ctx.unique_name("cust-")
    for seq in _SEQS:
        ddb.put_item(TableName=table, Item={"pk": {"S": owner}, "sk": {"N": str(seq)}})
    ddb.put_item(TableName=table, Item={"pk": {"S": other}, "sk": {"N": "5"}})

    role = ctx.unique_name("sim2real-xsvc-query-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="query-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:Query", "Resource": table_arn}]}))

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-ledger-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ledger = ag.create_resource(restApiId=api_id, parentId=root, pathPart="ledger")["id"]
    cust = ag.create_resource(restApiId=api_id, parentId=ledger, pathPart="{customer}")["id"]
    ag.put_method(restApiId=api_id, resourceId=cust, httpMethod="GET",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.customer": True})
    query = (
        '{"TableName": "' + table + '", "KeyConditionExpression": "pk = :p", '
        '"ExpressionAttributeValues": '
        '{":p": {"S": "$util.escapeJavaScript($input.params(\'customer\'))"}}}'
    )
    ag.put_integration(restApiId=api_id, resourceId=cust, httpMethod="GET", type="AWS",
                       integrationHttpMethod="POST",
                       uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/Query",
                       credentials=role_arn, passthroughBehavior="NEVER",
                       requestTemplates={"application/json": query})
    ag.put_method_response(restApiId=api_id, resourceId=cust, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=cust, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": _LIST_TEMPLATE})
    ag.create_deployment(restApiId=api_id, stageName="v1")
    base = f"{ctx.api_url(api_id, 'v1')}/ledger"

    # A new integration role's credentials can work and then fail again while IAM
    # propagates, so the read route must answer 200 three times in a row.
    deadline, pause, streak = time.monotonic() + 240, 1.0, 0
    while True:
        try:
            last = _signed_get(ctx, f"{base}/{owner}")
        except requests.RequestException as exc:
            last = (None, repr(exc))
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the ledger route never settled on 200; last answer {last!r}")
        if streak == 0:
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        else:
            time.sleep(2)

    listed = json.loads(last[1])
    assert listed == {"count": len(_SEQS), "seqs": sorted(_SEQS)}, (
        f"the partition came back as {listed!r}, expected count {len(_SEQS)} with seqs "
        f"{sorted(_SEQS)!r} in numeric order")

    status, text = _signed_get(ctx, f"{base}/{other}")
    assert (status, json.loads(text)) == (200, {"count": 1, "seqs": [5]}), (
        f"the second partition answered {status}: {text[:300]!r}")

    status, text = _signed_get(ctx, f"{base}/{ctx.unique_name('cust-')}")
    assert (status, json.loads(text)) == (200, {"count": 0, "seqs": []}), (
        f"an unknown partition answered {status}: {text[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
