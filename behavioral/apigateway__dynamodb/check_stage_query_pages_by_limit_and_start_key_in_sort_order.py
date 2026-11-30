"""stage-query-pages-by-limit-and-start-key-in-sort-order."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-query-pages-by-limit-and-start-key-in-sort-order"
GROUP = "integration"
SERVICES = ["apigateway", "dynamodb"]

_STAGE = "read"

_QUERY_TEMPLATE = (
    '{"TableName": "%s", "KeyConditionExpression": "pk = :p", '
    '"ExpressionAttributeValues": {":p": {"S": "$input.params(\'who\')"}}, "Limit": 2, '
    '"ScanIndexForward": #if($input.params(\'order\') == "desc")false#{else}true#end'
    '#if($input.params(\'after\') != ""), "ExclusiveStartKey": '
    '{"pk": {"S": "$input.params(\'who\')"}, "seq": {"N": "$input.params(\'after\')"}}#end}'
)
_PAGE_TEMPLATE = (
    "#set($rows = $input.path('$.Items'))"
    '{"notes": [#foreach($r in $rows)"$r.note.S"#if($foreach.hasNext),#end#end], '
    '"next": "$input.path(\'$.LastEvaluatedKey.seq.N\')"}'
)


def _on_exit(fn, *absent: str):
    """Cleanup running ``fn``; errors other than the listed not-found codes propagate."""
    def act() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return act


def _context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(ctx, creds, base: str, **query: str):
    """A SigV4-signed (execute-api) GET of base?query; returns (status, parsed body or text)."""
    url = f"{base}?{urllib.parse.urlencode(query)}"
    signed = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, method="GET", headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_context(ctx)) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage GET mapped to DynamoDB Query pages one partition in sort-key order.

    Limit 2 yields a LastEvaluatedKey that, fed back as ExclusiveStartKey, returns the rest with
    none; ScanIndexForward false reverses the order, and other partitions never appear.
    """
    apigw, ddb, iam = ctx.client("apigateway"), ctx.client("dynamodb"), ctx.client("iam")
    name = ctx.unique_name("sim2real-qpage-")
    tagset = [{"Key": "sim2real", "Value": name}]

    ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST", Tags=tagset,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                              {"AttributeName": "seq", "AttributeType": "N"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                   {"AttributeName": "seq", "KeyType": "RANGE"}])
    ctx.on_cleanup(_on_exit(lambda: (ddb.delete_table(TableName=name),
                                     ddb.get_waiter("table_not_exists").wait(
                                         TableName=name,
                                         WaiterConfig={"Delay": 2, "MaxAttempts": 90})),
                            "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=name)["Table"]["TableArn"]

    notes = {seq: ctx.unique_name(f"n{seq}-") for seq in (1, 2, 3)}
    for seq in (3, 1, 2):
        ddb.put_item(TableName=name, Item={"pk": {"S": "ann"}, "seq": {"N": str(seq)},
                                           "note": {"S": notes[seq]}})
    ddb.put_item(TableName=name, Item={"pk": {"S": "bob"}, "seq": {"N": "1"},
                                       "note": {"S": "other-partition"}})

    role_arn = iam.create_role(
        RoleName=name, Tags=tagset,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_on_exit(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="query", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Query", "Resource": table_arn}]}))
    ctx.on_cleanup(_on_exit(lambda: iam.delete_role_policy(RoleName=name, PolicyName="query"),
                            "NoSuchEntity"))

    api = apigw.create_rest_api(name=name, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": name})["id"]
    ctx.on_cleanup(_on_exit(lambda: apigw.delete_rest_api(restApiId=api), "NotFoundException"))
    root = [r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/"][0]
    notes_res = apigw.create_resource(restApiId=api, parentId=root, pathPart="notes")["id"]
    apigw.put_method(restApiId=api, resourceId=notes_res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api, resourceId=notes_res, httpMethod="GET", type="AWS",
        integrationHttpMethod="POST", credentials=role_arn,
        uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/Query",
        passthroughBehavior="WHEN_NO_TEMPLATES",
        requestTemplates={"application/json": _QUERY_TEMPLATE % name})
    apigw.put_method_response(restApiId=api, resourceId=notes_res, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api, resourceId=notes_res, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _PAGE_TEMPLATE})
    apigw.create_deployment(restApiId=api, stageName=_STAGE)

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the runner handed no credentials to sign stage requests with")
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    base = f"{ctx.api_url(api, _STAGE)}/notes"

    # The deployment and the role settle asynchronously: reread until DynamoDB items come back.
    status, page = 0, None
    for attempt in range(10):
        status, page = _get(ctx, creds, base, who="ann")
        if status == 200 and isinstance(page, dict) and page.get("notes"):
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    want = {"notes": [notes[1], notes[2]], "next": "2"}
    assert (status, page) == (200, want), f"first page {status} {page!r}, expected {want!r}"

    status, page = _get(ctx, creds, base, who="ann", after=want["next"])
    want = {"notes": [notes[3]], "next": ""}
    assert (status, page) == (200, want), f"second page {status} {page!r}, expected {want!r}"

    status, page = _get(ctx, creds, base, who="ann", order="desc")
    want = {"notes": [notes[3], notes[2]], "next": "2"}
    assert (status, page) == (200, want), f"descending page {status} {page!r}, expected {want!r}"

    status, page = _get(ctx, creds, base, who="bob")
    want = {"notes": ["other-partition"], "next": ""}
    assert (status, page) == (200, want), f"other partition {status} {page!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
