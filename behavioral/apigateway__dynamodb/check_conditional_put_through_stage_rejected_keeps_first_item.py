"""conditional-put-through-stage-rejected-keeps-first-item."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "conditional-put-through-stage-rejected-keeps-first-item"
GROUP = "service-integration"
SERVICES = ["apigateway", "dynamodb"]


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


def _signed(ctx, method, url, payload):
    """Send a SigV4 (execute-api) request as the run's caller; returns (status, text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "the run exposes no caller keys to sign with"
    body = json.dumps(payload).encode()
    req = AWSRequest(method=method, url=url, data=body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=body, headers=dict(req.headers.items()),
                            verify=ctx.http_verify, timeout=30)
    return resp.status_code, resp.text


def _note(ddb, table, key):
    item = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")
    return item["note"]["S"] if item else None


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A PutItem integration guarded by attribute_not_exists refuses a second write of one key:
    the stage maps DynamoDB's 400 to a 409 naming ConditionalCheckFailedException, and the
    stored item keeps the first value while a fresh key through the same route is written."""
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    table = ctx.unique_name("sim2real-xsvc-notes-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_discard(lambda t=table: _drop_table(ddb, t), "ResourceNotFoundException"))
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-put-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_discard(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="put-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn}]}))

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-notes-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    notes = ag.create_resource(restApiId=api_id, parentId=root, pathPart="notes")["id"]
    one = ag.create_resource(restApiId=api_id, parentId=notes, pathPart="{key}")["id"]
    ag.put_method(restApiId=api_id, resourceId=one, httpMethod="PUT",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.key": True})
    write = (
        '{"TableName": "' + table + '", '
        '"Item": {"pk": {"S": "$util.escapeJavaScript($input.params(\'key\'))"}, '
        '"note": {"S": "$util.escapeJavaScript($input.path(\'$.note\'))"}}, '
        '"ConditionExpression": "attribute_not_exists(pk)"}'
    )
    ag.put_integration(restApiId=api_id, resourceId=one, httpMethod="PUT", type="AWS",
                       integrationHttpMethod="POST",
                       uri=f"arn:aws:apigateway:{ctx.region}:dynamodb:action/PutItem",
                       credentials=role_arn, passthroughBehavior="NEVER",
                       requestTemplates={"application/json": write})
    for status in ("200", "409"):
        ag.put_method_response(restApiId=api_id, resourceId=one, httpMethod="PUT",
                               statusCode=status)
    ag.put_integration_response(
        restApiId=api_id, resourceId=one, httpMethod="PUT", statusCode="200",
        responseTemplates={"application/json": '{"stored": "$input.params(\'key\')"}'})
    ag.put_integration_response(
        restApiId=api_id, resourceId=one, httpMethod="PUT", statusCode="409",
        selectionPattern="400",
        responseTemplates={"application/json":
                           '{"kind": "$input.path(\'$.__type\')", '
                           '"detail": "$input.path(\'$.message\')"}'})
    ag.create_deployment(restApiId=api_id, stageName="v1")
    base = f"{ctx.api_url(api_id, 'v1')}/notes"

    # Warm-up through fresh keys of its own: a new integration role's credentials can work
    # and then fail again while IAM propagates, so three writes in a row must land.
    deadline, pause, streak, warm = time.monotonic() + 240, 1.0, 0, None
    while True:
        warm = ctx.unique_name("warm-")
        try:
            last = _signed(ctx, "PUT", f"{base}/{warm}", {"note": "warm"})
        except requests.RequestException as exc:
            last = (None, repr(exc))
        streak = streak + 1 if last[0] == 200 else 0
        if streak == 3:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never settled on writes; last answer {last!r}")
        if streak == 0:
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        else:
            time.sleep(2)
    assert _note(ddb, table, warm) == "warm", "the last warm-up write is not in the table"

    key = ctx.unique_name("k-")
    status, text = _signed(ctx, "PUT", f"{base}/{key}", {"note": "first"})
    assert (status, json.loads(text)) == (200, {"stored": key}), (
        f"first write answered {status}: {text[:300]!r}")

    status, text = _signed(ctx, "PUT", f"{base}/{key}", {"note": "second"})
    assert status == 409, f"overwrite answered {status}, expected the mapped 409: {text[:300]!r}"
    refusal = json.loads(text)
    got = (refusal["kind"].rsplit("#", 1)[-1], refusal["detail"])
    assert got == ("ConditionalCheckFailedException", "The conditional request failed"), (
        f"DynamoDB's refusal reached the caller as {got!r}")
    assert _note(ddb, table, key) == "first", (
        f"the guarded item now holds {_note(ddb, table, key)!r}, expected 'first'")

    fresh = ctx.unique_name("k-")
    status, text = _signed(ctx, "PUT", f"{base}/{fresh}", {"note": "second"})
    assert status == 200, f"a fresh key through the same route answered {status}: {text[:300]!r}"
    assert _note(ddb, table, fresh) == "second", (
        f"the fresh key holds {_note(ddb, table, fresh)!r}, expected 'second'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
