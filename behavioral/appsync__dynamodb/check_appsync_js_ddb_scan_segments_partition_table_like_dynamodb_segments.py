"""appsync-js-ddb-scan-segments-partition-table-like-dynamodb-segments."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-js-ddb-scan-segments-partition-table-like-dynamodb-segments"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

_SDL = """
type Query { slice(segment: Int!, of: Int!, after: String): AWSJSON }
schema { query: Query }
"""

# The module's scan() builds the Scan request; segment and totalSegments make it a parallel scan.
_HANDLER = """
import { util } from '@aws-appsync/utils';
import { scan } from '@aws-appsync/utils/dynamodb';

export function request(ctx) {
  return scan({
    segment: ctx.args.segment,
    totalSegments: ctx.args.of,
    consistentRead: true,
    nextToken: ctx.args.after,
  });
}

export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return { pks: ctx.result.items.map((it) => it.pk), after: ctx.result.nextToken ? ctx.result.nextToken : null };
}
"""

_DOC = "query S($s: Int!, $n: Int!, $a: String) { slice(segment: $s, of: $n, after: $a) }"
_SEGMENTS = 3
_ITEMS = 24


def _quietly_gone(delete, *missing):
    """A teardown that raises unless the delete succeeds or answers one of ``missing``."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _until(probe, accept, label, limit_s=150.0, pause_s=2.0):
    """Call ``probe`` until ``accept`` holds for its answer; raise with the last answer otherwise."""
    stop = time.monotonic() + limit_s
    while True:
        seen = probe()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(pause_s)


def _drop_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _direct_segment(ddb, table, segment):
    """The partition keys DynamoDB's own parallel Scan returns for ``segment``."""
    keys, start = [], {}
    for _ in range(10):
        page = ddb.scan(TableName=table, Segment=segment, TotalSegments=_SEGMENTS,
                        ConsistentRead=True, **start)
        keys += [it["pk"]["S"] for it in page["Items"]]
        if "LastEvaluatedKey" not in page:
            return keys
        start = {"ExclusiveStartKey": page["LastEvaluatedKey"]}
    raise AssertionError(f"segment {segment} of {table} did not end within 10 pages")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's scan() with segment and totalSegments runs a parallel Scan: its segments
    are disjoint, together hold every item, and each holds the keys DynamoDB's own segment does.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Scan.html#Scan.ParallelScan
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-pscan-")
    table_arn = ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=marker,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )["TableDescription"]["TableArn"]
    ctx.on_cleanup(_quietly_gone(lambda: ddb.delete_table(TableName=table),
                                 "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    role = ctx.unique_name("sim2real-xsvc-pscan-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=marker,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_quietly_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scan-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "dynamodb:Scan", "Resource": table_arn}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-pscan-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_quietly_gone(lambda: appsync.delete_graphql_api(apiId=api_id),
                                 "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    schema = _until(lambda: appsync.get_schema_creation_status(apiId=api_id)["status"],
                    lambda s: s in ("SUCCESS", "FAILED"), "schema creation")
    assert schema == "SUCCESS", f"schema creation ended in {schema!r}"

    source = ctx.unique_name("pscan").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="slice",
                            dataSourceName=source, code=_HANDLER,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url, route = ctx.endpoint_route(api["uris"]["GRAPHQL"])
    headers = {"x-api-key": api_key, **route}

    def page(segment, after):
        answer = requests.post(
            url, json={"query": _DOC, "variables": {"s": segment, "n": _SEGMENTS, "a": after}},
            headers=headers, timeout=30, verify=ctx.http_verify)
        assert answer.status_code == 200, (
            f"GraphQL answered HTTP {answer.status_code}: {answer.text[:300]}")
        return answer.json()

    pks = [f"unit-{n:02d}" for n in range(_ITEMS)]
    rows = [{"PutRequest": {"Item": {"pk": {"S": p}, "rank": {"N": str(n)}}}}
            for n, p in enumerate(pks)]
    for chunk in (rows[:12], rows[12:]):
        pending = {table: chunk}
        for attempt in range(6):
            pending = ddb.batch_write_item(RequestItems=pending).get("UnprocessedItems") or {}
            if not pending:
                break
            time.sleep(0.5 * 2 ** attempt)
        assert not pending, f"seeding left writes unprocessed: {pending!r}"

    # The role reaches AppSync only once IAM propagates.
    _until(lambda: page(0, None), lambda b: not b.get("errors"),
           "a clean scan once the data source role takes effect", limit_s=180.0)

    through_appsync = {}
    for segment in range(_SEGMENTS):
        keys, after = [], None
        for _ in range(10):
            body = page(segment, after)
            assert not body.get("errors"), f"segment {segment} answered {body.get('errors')!r}"
            result = json.loads(body["data"]["slice"])
            keys += result["pks"]
            after = result["after"]
            if after is None:
                break
        assert after is None, f"segment {segment} still had a page token after 10 pages"
        through_appsync[segment] = keys

    every = [k for keys in through_appsync.values() for k in keys]
    assert sorted(every) == pks, (
        f"the {_SEGMENTS} segments returned {len(every)} keys, {len(set(every))} distinct, "
        f"expected each of the {_ITEMS} items once")
    for segment in range(_SEGMENTS):
        direct = _direct_segment(ddb, table, segment)
        assert sorted(through_appsync[segment]) == sorted(direct), (
            f"segment {segment}: the resolver returned {sorted(through_appsync[segment])!r}, "
            f"DynamoDB's own segment holds {sorted(direct)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
