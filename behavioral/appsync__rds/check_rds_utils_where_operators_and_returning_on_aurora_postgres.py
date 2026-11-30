"""rds-utils-where-operators-and-returning-on-aurora-postgres."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-utils-where-operators-and-returning-on-aurora-postgres"
GROUP = "data-plane"
SERVICES = ["appsync", "rds"]

_DB = "skyatlas"
_COLUMNS = {"id", "name", "mag", "note"}
# id, name, mag, note: note is NULL on two rows so attributeExists has rows to drop.
_SEED = [
    (1, "altair", 8, "bright"),
    (2, "antares", 10, None),
    (3, "vega", 3, "blue"),
    (4, "deneb", 12, None),
    (5, "rigel", 1, "giant"),
]

_SCHEMA = """
type Mutation {
  addStarAll(id: Int!, name: String!, mag: Int!, note: String!): AWSJSON
  addStarSome(id: Int!, name: String!, mag: Int!, note: String!): AWSJSON
}
type Query { findStars(where: String!): AWSJSON }
schema { query: Query mutation: Mutation }
"""

_FIND_CODE = """
import { select, createPgStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  const where = JSON.parse(ctx.args.where);
  return createPgStatement(select({ table: 'stars', where, orderBy: [{ column: 'id' }] }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0];
}
"""

_ADD_CODE = """
import { insert, createPgStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  const { id, name, mag, note } = ctx.args;
  return createPgStatement(insert({ table: 'stars', values: { id, name, mag, note }, returning: RET }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0][0];
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    """``cap_s``, cut to what the runner has left less a margin so a wait fails with its message."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _wait_gone(ctx, describe, what: str, cap_s: float) -> None:
    """Poll ``describe`` until it raises a not-found fault."""
    deadline = time.monotonic() + _bounded(ctx, cap_s)
    pause = 2.0
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("DBInstanceNotFound", "DBClusterNotFoundFault"):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still exists after {cap_s}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_instance(ctx, rds, instance_id: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait_gone(
        ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
        f"instance {instance_id}", 1200,
    )


def _drop_cluster(ctx, rds, cluster_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait_gone(
        ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
        f"cluster {cluster_id}", 900,
    )


def _wait_instance(ctx, rds, instance_id: str) -> None:
    deadline = time.monotonic() + _bounded(ctx, 1200)
    pause = 2.0
    while True:
        status = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0][
            "DBInstanceStatus"
        ]
        if status == "available":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} is {status!r}, not available")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _sql(data, cluster_arn: str, secret_arn: str, statement: str) -> dict:
    """ExecuteStatement, retrying while the Data API reports the new cluster not ready yet."""
    for attempt in range(10):
        try:
            return data.execute_statement(
                resourceArn=cluster_arn, secretArn=secret_arn, database=_DB, sql=statement,
                formatRecordsAs="JSON",
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("DatabaseResumingException", "BadRequestException") or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    raise AssertionError("unreachable")


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> dict:
    resp = requests.post(
        url, json={"query": query, "variables": variables},
        headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _matches(op: str, value, arg) -> bool:
    """The row predicate each documented where-operator stands for, NULL never matching."""
    if op == "attributeExists":
        return (value is not None) == arg
    if value is None:
        return False
    if op == "eq":
        return value == arg
    if op == "ne":
        return value != arg
    if op == "lt":
        return value < arg
    if op == "le":
        return value <= arg
    if op == "gt":
        return value > arg
    if op == "ge":
        return value >= arg
    if op == "contains":
        return arg in value
    if op == "notContains":
        # AWS sends notContains's value to NOT LIKE as given, with no % wildcards around it.
        return value != arg
    if op == "beginsWith":
        return value.startswith(arg)
    if op == "between":
        return arg[0] <= value <= arg[1]
    if op == "size":
        ((inner, n),) = arg.items()
        return _matches(inner, len(value), n)
    raise AssertionError(f"no predicate for {op!r}")


def _expected_ids(cond: dict) -> list:
    rows = [dict(zip(("id", "name", "mag", "note"), r)) for r in _SEED]

    def hit(row, c):
        if "or" in c:
            return any(hit(row, sub) for sub in c["or"])
        return all(_matches(op, row[col], arg) for col, ops in c.items() for op, arg in ops.items())

    return [r["id"] for r in rows if hit(row=r, c=cond)]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The rds module's select filters live Aurora PostgreSQL rows by every documented where
    operator, joins keys with AND and an or array with OR, and returns every column by default;
    insert returning '*' yields the whole row and a column array only those columns.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-rds-js.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    user = "atlasowner"
    password = "Pw" + secrets.token_hex(16)
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-rdsutil-secret-"),
        SecretString=json.dumps({"username": user, "password": password}),
        Tags=tag,
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    subnet_group = ctx.unique_name("sim2real-rdsutil-sng-").lower()
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real rds utils",
        SubnetIds=ctx.network().subnet_ids, Tags=tag,
    )
    ctx.on_cleanup(_teardown(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        "DBSubnetGroupNotFoundFault",
    ))

    cluster_id = ctx.unique_name("sim2real-rdsutil-").lower().replace("_", "-")[:60]
    version = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    cluster_arn = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-postgresql", EngineVersion=version,
        MasterUsername=user, MasterUserPassword=password, DatabaseName=_DB,
        EnableHttpEndpoint=True, DBSubnetGroupName=subnet_group, StorageEncrypted=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1}, Tags=tag,
    )["DBCluster"]["DBClusterArn"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, cluster_id))

    instance_id = f"{cluster_id[:56]}-w1"
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql", DBInstanceClass="db.serverless",
        PubliclyAccessible=False, Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, instance_id))
    _wait_instance(ctx, rds, instance_id)

    _sql(data, cluster_arn, secret_arn,
         "CREATE TABLE stars (id INT PRIMARY KEY, name TEXT NOT NULL, mag INT NOT NULL, note TEXT)")
    values = ", ".join(
        f"({i}, '{n}', {m}, {'NULL' if t is None else repr(t)})" for i, n, m, t in _SEED
    )
    _sql(data, cluster_arn, secret_arn, f"INSERT INTO stars (id, name, mag, note) VALUES {values}")

    role_name = ctx.unique_name("sim2real-rdsutil-role-")
    role_arn = iam.create_role(
        RoleName=role_name, Tags=tag,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="data-api",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "rds-data:ExecuteStatement", "Resource": cluster_arn},
                {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="data-api"), "NoSuchEntity"
    ))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rdsutil-api-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + _bounded(ctx, 120)
    while (status := appsync.get_schema_creation_status(apiId=api_id))["status"] != "SUCCESS":
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        assert time.monotonic() < deadline, f"schema creation still {status!r}"
        time.sleep(2)

    appsync.create_data_source(
        apiId=api_id, name="atlas", type="RELATIONAL_DATABASE", serviceRoleArn=role_arn,
        relationalDatabaseConfig={
            "relationalDatabaseSourceType": "RDS_HTTP_ENDPOINT",
            "rdsHttpEndpointConfig": {
                "awsRegion": ctx.region, "dbClusterIdentifier": cluster_arn,
                "databaseName": _DB, "awsSecretStoreArn": secret_arn,
            },
        },
    )
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="findStars",
                            dataSourceName="atlas", runtime=runtime, code=_FIND_CODE)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="addStarAll",
                            dataSourceName="atlas", runtime=runtime,
                            code=_ADD_CODE.replace("RET", "'*'"))
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="addStarSome",
                            dataSourceName="atlas", runtime=runtime,
                            code=_ADD_CODE.replace("RET", "['id', 'name']"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    find = "query F($w: String!) { findStars(where: $w) }"

    def rows_for(cond: dict) -> list:
        body = _graphql(ctx, url, key, find, {"w": json.dumps(cond)})
        assert "errors" not in body, f"findStars({cond!r}) answered errors {body.get('errors')!r}"
        return json.loads(body["data"]["findStars"])

    # The role is new: retry the first read while AppSync cannot assume it yet.
    for attempt in range(10):
        body = _graphql(ctx, url, key, find, {"w": "{}"})
        if "errors" not in body:
            break
        assert attempt < 9, f"findStars never answered without errors: {body['errors']!r}"
        time.sleep(min(2 * 2**attempt, 20))
    everything = json.loads(body["data"]["findStars"])
    assert [r["id"] for r in everything] == [1, 2, 3, 4, 5], (
        f"an empty where returned ids {[r.get('id') for r in everything]!r}, expected all five rows"
    )
    # toJsonObject leaves a NULL column out of its row, so a NULL note drops that key.
    seeded = [
        {k: v for k, v in zip(("id", "name", "mag", "note"), r) if v is not None} for r in _SEED
    ]
    assert everything == seeded, (
        f"select with no columns returned {everything!r}; expected every column of {seeded!r}"
    )
    assert set(everything[0]) == _COLUMNS, f"a full row carried keys {sorted(everything[0])!r}"

    conditions = [
        {"mag": {"eq": 3}},
        {"name": {"ne": "vega"}},
        {"mag": {"le": 8}},
        {"mag": {"lt": 8}},
        {"mag": {"ge": 10}},
        {"mag": {"gt": 10}},
        {"name": {"contains": "an"}},
        {"name": {"notContains": "e"}},
        {"name": {"notContains": "vega"}},
        {"name": {"beginsWith": "a"}},
        {"mag": {"between": [3, 10]}},
        {"note": {"attributeExists": True}},
        {"name": {"size": {"eq": 5}}},
        # Two keys: each alone matches more rows than both together.
        {"name": {"beginsWith": "a"}, "mag": {"gt": 9}},
        # An or array: the union of two disjoint conditions.
        {"or": [{"mag": {"lt": 2}}, {"name": {"eq": "deneb"}}]},
    ]
    for cond in conditions:
        want = _expected_ids(cond)
        got = [r["id"] for r in rows_for(cond)]
        assert got == want, f"where {cond!r} returned ids {got!r}, expected {want!r}"

    add = ("mutation A($i: Int!, $n: String!, $m: Int!, $t: String!) "
           "{ %s(id: $i, name: $n, mag: $m, note: $t) }")
    body = _graphql(ctx, url, key, add % "addStarAll", {"i": 6, "n": "sirius", "m": 0, "t": "dog"})
    assert "errors" not in body, f"addStarAll answered errors {body.get('errors')!r}"
    returned_all = json.loads(body["data"]["addStarAll"])
    assert returned_all == {"id": 6, "name": "sirius", "mag": 0, "note": "dog"}, (
        f"insert returning '*' gave {returned_all!r}, expected the whole inserted row"
    )

    body = _graphql(ctx, url, key, add % "addStarSome", {"i": 7, "n": "polaris", "m": 2, "t": "pole"})
    assert "errors" not in body, f"addStarSome answered errors {body.get('errors')!r}"
    returned_some = json.loads(body["data"]["addStarSome"])
    assert returned_some == {"id": 7, "name": "polaris"}, (
        f"insert returning ['id', 'name'] gave {returned_some!r}, expected only those two columns"
    )

    stored = json.loads(_sql(
        data, cluster_arn, secret_arn, "SELECT id, name, mag, note FROM stars WHERE id >= 6 ORDER BY id"
    )["formattedRecords"])
    assert stored == [
        {"id": 6, "name": "sirius", "mag": 0, "note": "dog"},
        {"id": 7, "name": "polaris", "mag": 2, "note": "pole"},
    ], (
        f"the Data API read the inserted rows as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
