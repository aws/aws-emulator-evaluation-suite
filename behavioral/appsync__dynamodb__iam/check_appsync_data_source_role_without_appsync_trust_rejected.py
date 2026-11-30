"""appsync-data-source-role-without-appsync-trust-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-data-source-role-without-appsync-trust-rejected"
GROUP = "permissions"
SERVICES = ["appsync", "dynamodb", "iam"]

_SDL = """
schema { query: Query }
type Badge { holder: ID! level: Int }
type Query { trusted(holder: ID!): Badge untrusted(holder: ID!): Badge }
"""

_READ = """
import { util } from '@aws-appsync/utils';
import { get } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return get({ key: { holder: ctx.args.holder }, consistentRead: true });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result;
}
"""

_TRUSTED = "query T($h: ID!) { trusted(holder: $h) { holder level } }"
_UNTRUSTED = "query U($h: ID!) { untrusted(holder: $h) { holder level } }"


def _trust(service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _gone(undo, *missing):
    """Cleanup that raises on a failed delete unless the error says the resource is already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_for(ctx, probe, done, what, cap_s=120.0):
    """Read ``probe()`` every 2 s until ``done`` holds; raise naming the last read otherwise."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 5.0))
    end = time.monotonic() + limit
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _signing_keys(ctx):
    """The keys the check's clients sign with, as ``ctx.subprocess_env()`` hands them to a tool."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no keys to sign the GraphQL request with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_signed(ctx, url, document, variables):
    """POST a GraphQL document signed with SigV4 for ``appsync``; return (status, decoded body)."""
    body = json.dumps({"query": document, "variables": variables}).encode()
    unsigned = AWSRequest(method="POST", url=url, data=body,
                          headers={"content-type": "application/json"})
    keys = _signing_keys(ctx)
    SigV4Auth(keys, "appsync", ctx.region).add_auth(unsigned)
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(unsigned.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


# What AppSync answers while a role created moments ago is not yet usable everywhere.
_SETTLING = ("Unable to assume role ", "The security token included in the request is invalid.")
# The role's GetItem grant, attached moments ago, can lag behind the role itself.
_GRANT_LAG = "is not authorized to perform: dynamodb:GetItem"


def _role_settling(reply):
    """True while AppSync cannot yet assume the new role or use its new GetItem grant."""
    messages = [str(e.get("message", "")) for e in reply[1].get("errors") or []]
    return any(m.startswith(_SETTLING) or _GRANT_LAG in m for m in messages)


def _settled(ctx, url, document, variables):
    """A signed request, sent again only while a role created moments ago is propagating."""
    return _wait_for(ctx, lambda: _post_signed(ctx, url, document, variables),
                     lambda r: not _role_settling(r), "the data source role becoming assumable")


def _role(ctx, iam, service, table_arn):
    """A role trusting ``service`` that may read the table; returns its ARN and name."""
    name = ctx.unique_name("sim2real-xsvc-badge-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-badges", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn}]}))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-badges"),
                         "NoSuchEntity"))
    return iam.get_role(RoleName=name)["Role"]["Arn"], name


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A data source whose existing role does not trust appsync.amazonaws.com cannot reach DynamoDB:
    its reads fail to assume the role while a trusting twin reads, until the trust policy is fixed.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/attaching-a-data-source.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-badges-")
    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "holder", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "holder", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    ddb.put_item(TableName=table, Item={"holder": {"S": "kim"}, "level": {"N": "3"}})

    trusted_arn, _ = _role(ctx, iam, "appsync.amazonaws.com", table_arn)
    untrusted_arn, untrusted_name = _role(ctx, iam, "lambda.amazonaws.com", table_arn)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-badge-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    for field, role_arn in (("trusted", trusted_arn), ("untrusted", untrusted_arn)):
        appsync.create_data_source(
            apiId=api_id, name=f"{field}_badges", type="AMAZON_DYNAMODB", serviceRoleArn=role_arn,
            dynamodbConfig={"tableName": table, "awsRegion": ctx.region},
        )
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=f"{field}_badges",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_READ,
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    code, body = _settled(ctx, url, _TRUSTED, {"h": "kim"})
    assert (code, body) == (200, {"data": {"trusted": {"holder": "kim", "level": 3}}}), (
        f"the trusting twin read answered {code}: {body!r}"
    )
    # The twin keeps reading while the untrusted source keeps failing: three rounds in a row.
    for _ in range(3):
        code, body = _post_signed(ctx, url, _UNTRUSTED, {"h": "kim"})
        assert code == 200, f"the untrusted data source answered HTTP {code}: {body!r}"
        assert body.get("data") == {"untrusted": None}, f"the refused field must read null, got {body!r}"
        errors = body.get("errors") or []
        assert len(errors) == 1, f"the refused read must carry one error, got {body!r}"
        refused = errors[0]
        assert refused.get("path") == ["untrusted"], f"the refusal must name untrusted, got {refused!r}"
        assert refused.get("errorType") == "Unauthorized", (
            f"a role that does not trust appsync must refuse as Unauthorized, got {refused!r}"
        )
        assert refused.get("data") is None, f"the refusal must carry no data, got {refused!r}"
        message = str(refused.get("message", ""))
        assert message.startswith("Unable to assume role ") and untrusted_arn in message, (
            f"the refusal must say the untrusted role could not be assumed, got {refused!r}"
        )
        code, body = _settled(ctx, url, _TRUSTED, {"h": "kim"})
        assert body == {"data": {"trusted": {"holder": "kim", "level": 3}}}, (
            f"the trusting twin stopped reading: {body!r}"
        )
    sources = appsync.get_data_source(apiId=api_id, name="untrusted_badges")["dataSource"]
    assert sources["serviceRoleArn"] == untrusted_arn, f"the data source role changed: {sources!r}"

    iam.update_assume_role_policy(RoleName=untrusted_name, PolicyDocument=_trust("appsync.amazonaws.com"))
    code, body = _wait_for(
        ctx, lambda: _post_signed(ctx, url, _UNTRUSTED, {"h": "kim"}),
        lambda r: not r[1].get("errors"), "the read through the re-trusted role",
    )
    assert (code, body) == (200, {"data": {"untrusted": {"holder": "kim", "level": 3}}}), (
        f"after trusting appsync the same read answered {code}: {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
