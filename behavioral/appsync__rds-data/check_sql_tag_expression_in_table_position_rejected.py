"""sql-tag-expression-in-table-position-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sql-tag-expression-in-table-position-rejected"
GROUP = "rds-resolver"
SERVICES = ["appsync", "rds-data"]

DB = "inventory"
DELETE_PREFIX = "DELETE FROM "

SCHEMA = """
type Query { unused: Int }
type Mutation { removeFrom(table: String!, id: Int!): Int removePart(id: Int!): Int }
"""

COUNTING = """
import { util } from '@aws-appsync/utils';
import { sql, createPgStatement } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createPgStatement(%s);
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return JSON.parse(ctx.result).sqlStatementResults[0].numberOfRecordsUpdated;
}
"""

RESOLVERS = {
    ("Mutation", "removeFrom"): COUNTING % ("sql`" + DELETE_PREFIX + "${ctx.args.table} WHERE id = ${ctx.args.id}`"),
    ("Mutation", "removePart"): COUNTING % ("sql`" + DELETE_PREFIX + "parts WHERE id = ${ctx.args.id}`"),
}


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, probe, what, budget_s):
    """Return the first truthy ``probe()``; read first, back off from 2 s, raise at the deadline."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60))
    end = time.monotonic() + cap
    pause = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not reached within {cap:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _instance_state(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]["DBInstanceStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return "gone"
        raise


def _cluster_absent(rds, ident):
    try:
        rds.describe_db_clusters(DBClusterIdentifier=ident)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return True
        raise
    return False


def _drop_instance(ctx, rds, ident):
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _poll(ctx, lambda: _instance_state(rds, ident) == "gone", f"deletion of instance {ident}", budget_s=1200)


def _drop_cluster(ctx, rds, ident):
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _poll(ctx, lambda: _cluster_absent(rds, ident), f"deletion of cluster {ident}", budget_s=1200)


def _aurora(ctx, base, tag):
    """A one-writer Aurora PostgreSQL Serverless v2 cluster with the Data API; returns (arn, secret, writer)."""
    rds = ctx.client("rds")
    group = base + "-net"
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real aurora subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"))
    engine = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)["DBEngineVersions"][0]
    made = rds.create_db_cluster(
        DBClusterIdentifier=base,
        Engine="aurora-postgresql",
        EngineVersion=engine["EngineVersion"],
        DatabaseName=DB,
        MasterUsername="stock_owner",
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=tag,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, base))
    writer = base + "-w1"
    rds.create_db_instance(
        DBInstanceIdentifier=writer,
        DBClusterIdentifier=base,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, writer))
    cluster_arn = made["DBClusterArn"]
    cluster_shape = rf"arn:[^:]+:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:{re.escape(base.lower())}"
    assert re.fullmatch(cluster_shape, cluster_arn), f"DBClusterArn does not name cluster {base} in this account and Region"
    secret_arn = made["MasterUserSecret"]["SecretArn"]
    secret_shape = rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:.+"
    assert re.fullmatch(secret_shape, secret_arn), "the managed secret ARN is not a Secrets Manager secret ARN of this account and Region"
    return cluster_arn, secret_arn, writer


def _resolver_role(ctx, base, cluster_arn, secret_arn, tag):
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(base)}", arn), f"the role ARN does not name role {base} in this account"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "rds-data:ExecuteStatement", "Resource": cluster_arn},
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
        ],
    }
    iam.put_role_policy(RoleName=base, PolicyName="sql-access", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=base, PolicyName="sql-access"), "NoSuchEntity"))
    return arn


def _graphql_api(ctx, base, role_arn, cluster_arn, secret_arn, resolvers):
    """An AWS_IAM GraphQL API over the cluster; ``resolvers`` maps (type, field) to JS code."""
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(name=base, authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    assert isinstance(api_id, str) and api_id, "CreateGraphqlApi returned an empty apiId"
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    _poll(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS", "schema creation", budget_s=120)
    appsync.create_data_source(
        apiId=api_id,
        name="aurora",
        type="RELATIONAL_DATABASE",
        serviceRoleArn=role_arn,
        relationalDatabaseConfig={
            "relationalDatabaseSourceType": "RDS_HTTP_ENDPOINT",
            "rdsHttpEndpointConfig": {
                "awsRegion": ctx.region,
                "dbClusterIdentifier": cluster_arn,
                "databaseName": DB,
                "awsSecretStoreArn": secret_arn,
            },
        },
    )
    for (type_name, field), code in resolvers.items():
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="aurora",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=code,
        )
    uri = api["uris"]["GRAPHQL"]
    assert re.fullmatch(r"https://[^/\s]+/graphql", uri), "the GRAPHQL URI is not an https URL ending in /graphql"
    return ctx.endpoint_url(uri)


def _sql(rds_data, cluster_arn, secret_arn, text, **extra):
    return rds_data.execute_statement(resourceArn=cluster_arn, secretArn=secret_arn, database=DB, sql=text, **extra)


def _data_api_up(rds_data, cluster_arn, secret_arn):
    try:
        _sql(rds_data, cluster_arn, secret_arn, "SELECT 1")
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("DatabaseResumingException", "DatabaseNotFoundException", "BadRequestException"):
            return False
        raise
    return True


def _post(ctx, url, query, variables):
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    return requests.post(url, data=body, headers=dict(req.headers), timeout=60, verify=ctx.http_verify).json()


def _first_call(ctx, url, query, variables):
    """The first resolver call, repeated while the new role is still refused."""
    out = {}
    for attempt in range(10):
        out = _post(ctx, url, query, variables)
        if not any("not authorized" in (e.get("message") or "").lower() for e in out.get("errors") or []):
            return out
        time.sleep(min(2 * 1.6**attempt, 20))
    return out


def _rows(rds_data, cluster_arn, secret_arn, text):
    return json.loads(_sql(rds_data, cluster_arn, secret_arn, text, formatRecordsAs="JSON")["formattedRecords"])


def _ids(rds_data, cluster_arn, secret_arn):
    return [r["id"] for r in _rows(rds_data, cluster_arn, secret_arn, "SELECT id FROM parts ORDER BY id")]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A sql tagged template expression is sent as a bound parameter, so one in the table position is
    refused by the database as a syntax error and deletes nothing, while a static table name works.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-rds-js.html
    """
    base = ctx.unique_name("sim2real-xsvc-tbl")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    cluster_arn, secret_arn, writer = _aurora(ctx, base, tag)
    role_arn = _resolver_role(ctx, base, cluster_arn, secret_arn, tag)
    url = _graphql_api(ctx, base, role_arn, cluster_arn, secret_arn, RESOLVERS)
    rds_data = ctx.client("rds-data")
    _poll(ctx, lambda: _instance_state(ctx.client("rds"), writer) == "available", "writer available", budget_s=1500)
    _poll(ctx, lambda: _data_api_up(rds_data, cluster_arn, secret_arn), "Data API answering", budget_s=300)
    _sql(rds_data, cluster_arn, secret_arn, "CREATE TABLE parts (id int PRIMARY KEY, label text NOT NULL, qty int NOT NULL)")
    _sql(rds_data, cluster_arn, secret_arn, "INSERT INTO parts VALUES (1, 'bolt', 4), (2, 'nut', 9), (3, 'pin', 2)")

    remove_part = "mutation($i: Int!) { removePart(id: $i) }"
    control = _first_call(ctx, url, remove_part, {"i": 2})
    assert not control.get("errors"), f"the static-table delete returned errors: {control.get('errors')!r}"
    assert control["data"]["removePart"] == 1, f"the static-table delete removed {control['data']['removePart']!r} rows"

    refused = _post(ctx, url, "mutation($t: String!, $i: Int!) { removeFrom(table: $t, id: $i) }", {"t": "parts", "i": 1})
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"the table-parameter delete should return one error, got {refused!r}"
    position = len(DELETE_PREFIX) + 1
    database_message = f'ERROR: syntax error at or near "$1"; Position: {position}; SQLState: 42601'
    expected = "RDSHttp:" + json.dumps({"message": database_message}, separators=(",", ":"))
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("400 Bad Request", expected), f"the table-parameter delete was refused with {got!r}"
    assert refused["data"]["removeFrom"] is None, f"the refused field resolved to {refused['data']['removeFrom']!r}"

    left = _ids(rds_data, cluster_arn, secret_arn)
    assert left == [1, 3], f"only the static-table delete should have removed a row; the Data API read ids {left!r}"

    again = _post(ctx, url, remove_part, {"i": 1})
    assert not again.get("errors"), f"the static-table delete of the refused id returned errors: {again.get('errors')!r}"
    assert again["data"]["removePart"] == 1, f"the static-table delete removed {again['data']['removePart']!r} rows"
    final = _ids(rds_data, cluster_arn, secret_arn)
    assert final == [3], f"the Data API read ids {final!r} after the static-table delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
