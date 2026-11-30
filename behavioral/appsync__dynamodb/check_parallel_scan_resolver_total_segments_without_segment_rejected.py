"""parallel-scan-resolver-total-segments-without-segment-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-scan-resolver-total-segments-without-segment-rejected"
GROUP = "data-plane"
SERVICES = ["appsync", "dynamodb"]

SDL = """
type Tile { code: ID! row: Int }
type TilePage { items: [Tile] }
type Query { part(segment: Int): TilePage }
schema { query: Query }
"""

# totalSegments is always 2; segment is passed through only when the caller names one.
PARTITIONED_SCAN = """export function request(ctx) {
  const req = { operation: 'Scan', totalSegments: 2, consistentRead: true };
  if (ctx.args.segment !== undefined && ctx.args.segment !== null) {
    req.segment = ctx.args.segment;
  }
  return req;
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result;
}
"""

TILES = [f"t{n:02d}" for n in range(8)]
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
PART_Q = "{ part%s { items { code row } } }"


def _teardown(undo, *not_found):
    """Wrap ``undo`` so a delete that fails for any reason but not-found raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what, cap_s=180.0):
    """Repeat ``read`` until ``done`` accepts it, within the time the check has left."""
    left = ctx.time_left()
    budget = max(15.0, min(cap_s, (left if left is not None else cap_s) - 45.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget:.0f}s, last read {value!r}")
        time.sleep(2)


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: a CA bundle path, verify, or not verify."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _graphql(ctx, url, api_key, query):
    """POST ``query`` to the GraphQL endpoint under the API key and decode the answer."""
    req = urllib.request.Request(url, data=json.dumps({"query": query}).encode(),
                                 method="POST",
                                 headers={"Content-Type": "application/json",
                                          "x-api-key": api_key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        return {"httpStatus": exc.code, "raw": exc.read().decode("utf-8", "replace")}


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Scan resolver giving totalSegments without segment is refused and returns nothing, while
    segments 0 and 1 of the same parallel scan split the DynamoDB table into disjoint halves.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/js-aws-appsync-resolver-reference-dynamodb-scan.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")

    table = ctx.unique_name("sim2real-xsvc-pscan-")
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     KeySchema=[{"AttributeName": "code", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "code", "AttributeType": "S"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    described = _poll(ctx, lambda: ddb.describe_table(TableName=table)["Table"],
                      lambda t: t["TableStatus"] == "ACTIVE", "table ACTIVE")
    for row, code in enumerate(TILES):
        ddb.put_item(TableName=table, Item={"code": {"S": code}, "row": {"N": str(row)}})

    role = ctx.unique_name("sim2real-xsvc-pscan-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop_role():
        try:
            iam.delete_role_policy(RoleName=role, PolicyName="parallel-scan")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(drop_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="parallel-scan", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["dynamodb:Scan"], "Resource": described["TableArn"]}]}))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-pscan-"),
                                     authenticationType="API_KEY",
                                     tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    created = _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                    lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert created["status"] == "SUCCESS", f"schema creation ended as {created!r}"
    api_key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(apiId=api_id, name="tiles", type="AMAZON_DYNAMODB",
                               serviceRoleArn=role_arn,
                               dynamodbConfig={"tableName": table, "awsRegion": ctx.region})
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="part",
                            dataSourceName="tiles", runtime=JS, code=PARTITIONED_SCAN)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Segment 0 is read again only while the data source's new role is still propagating.
    first = _poll(ctx, lambda: _graphql(ctx, url, api_key, PART_Q % "(segment: 0)"),
                  lambda r: (r.get("data") or {}).get("part") is not None, "segment 0 answering")
    second = _graphql(ctx, url, api_key, PART_Q % "(segment: 1)")
    assert "errors" not in first and "errors" not in second, (
        f"a named segment reported errors: {first!r} / {second!r}"
    )
    half_a = [i["code"] for i in first["data"]["part"]["items"]]
    assert (second.get("data") or {}).get("part") is not None, f"segment 1 gave {second!r}"
    half_b = [i["code"] for i in second["data"]["part"]["items"]]
    assert not set(half_a) & set(half_b), f"segments 0 and 1 overlap: {half_a!r} / {half_b!r}"
    assert sorted(half_a + half_b) == TILES, (
        f"segments 0 and 1 together returned {sorted(half_a + half_b)!r}, expected {TILES!r}"
    )

    refused = _graphql(ctx, url, api_key, PART_Q % "")
    assert refused.get("data") == {"part": None}, (
        f"totalSegments without segment still returned data: {refused!r}"
    )
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected a single error for the missing segment, got {refused!r}"
    seen = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert seen == ("Code", "If TotalSegments is provided, Segment must be provided", ["part"]), (
        f"totalSegments without segment was refused as {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
