"""rds-insert-utility-quotes-mixed-case-columns-and-binds-values."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-insert-utility-quotes-mixed-case-columns-and-binds-values"
GROUP = "rds-resolver"
SERVICES = ["appsync", "rds", "rds-data"]

DB_NAME = "gadget_store"
# A value that would end the statement early if it were spliced into the SQL text.
HOSTILE = "o'hara\"); DROP TABLE gadgets; --"

SDL = """
type Gadget { id: Int ownerName: String rank: Int }
type Query { ping: Int }
type Mutation { addGadget(ownerName: String!, rank: Int!): Gadget }
schema { query: Query mutation: Mutation }
"""

RESOLVER = """
import { util } from '@aws-appsync/utils';
import { insert, createPgStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createPgStatement(insert({ table: 'gadgets', values: ctx.args, returning: '*' }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0][0];
}
"""


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, what, budget_s):
    """Poll ``read`` until it returns truthy, backing off from 2 s; raise at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _instance_status(rds, instance_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]["DBInstanceStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _cluster_gone(rds, cluster_id):
    try:
        rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return True
        raise
    return False


def _delete_instance(ctx, rds, instance_id):
    try:
        rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _wait(ctx, lambda: _instance_status(rds, instance_id) is None, "instance deletion", 1200)


def _delete_cluster(ctx, rds, cluster_id):
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait(ctx, lambda: _cluster_gone(rds, cluster_id), "cluster deletion", 1200)


def _database(ctx, name, tag):
    """An Aurora PostgreSQL Serverless v2 cluster with the Data API on; returns (arn, secret_arn)."""
    rds = ctx.client("rds")
    subnet_group = name + "-subnets"
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real rds resolver",
        SubnetIds=ctx.network().subnet_ids,
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group), "DBSubnetGroupNotFoundFault"))
    version = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)["DBEngineVersions"][0]
    cluster = rds.create_db_cluster(
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        EngineVersion=version["EngineVersion"],
        DatabaseName=DB_NAME,
        MasterUsername="store_admin",
        ManageMasterUserPassword=True,
        EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=subnet_group,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        Tags=tag,
    )["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, name))
    instance_id = name + "-writer"
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=name,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, instance_id))
    return cluster["DBClusterArn"], cluster["MasterUserSecret"]["SecretArn"], instance_id


def _service_role(ctx, name, cluster_arn, secret_arn, tag):
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["rds-data:ExecuteStatement"], "Resource": cluster_arn},
            {"Effect": "Allow", "Action": ["secretsmanager:GetSecretValue"], "Resource": secret_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="data-api", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="data-api"), "NoSuchEntity"))
    return role["Arn"]


def _sql(rds_data, cluster_arn, secret_arn, statement):
    return rds_data.execute_statement(
        resourceArn=cluster_arn, secretArn=secret_arn, database=DB_NAME, sql=statement, formatRecordsAs="JSON"
    )


def _data_api_ready(rds_data, cluster_arn, secret_arn):
    try:
        _sql(rds_data, cluster_arn, secret_arn, "SELECT 1")
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("DatabaseResumingException", "BadRequestException", "DatabaseNotFoundException"):
            return False
        raise
    return True


def _graphql(ctx, url, query, variables):
    """POST a SigV4-signed GraphQL request; returns the parsed body."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    body = json.dumps({"query": query, "variables": variables}).encode()
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    resp = requests.post(url, data=body, headers=dict(signed.headers), timeout=60, verify=ctx.http_verify)
    return resp.json()


def _until_authorized(ctx, url, query, variables):
    """The first resolver call, retried while the new role's grant is still propagating."""
    for attempt in range(10):
        out = _graphql(ctx, url, query, variables)
        errors = out.get("errors") or []
        if not any("not authorized" in (e.get("message") or "") for e in errors):
            return out
        time.sleep(min(2 * 1.5**attempt, 20))
    return out


def _api(ctx, name, role_arn, cluster_arn, secret_arn, sdl, resolvers):
    """An IAM-authorized GraphQL API whose ``resolvers`` ((type, field) -> code) read the cluster."""
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(name=name, authenticationType="AWS_IAM", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=sdl.encode())
    _wait(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS", "schema", 120)
    appsync.create_data_source(
        apiId=api_id,
        name="catalog_db",
        type="RELATIONAL_DATABASE",
        serviceRoleArn=role_arn,
        relationalDatabaseConfig={
            "relationalDatabaseSourceType": "RDS_HTTP_ENDPOINT",
            "rdsHttpEndpointConfig": {
                "awsRegion": ctx.region,
                "dbClusterIdentifier": cluster_arn,
                "databaseName": DB_NAME,
                "awsSecretStoreArn": secret_arn,
            },
        },
    )
    for (type_name, field), code in resolvers.items():
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="catalog_db",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=code,
        )
    return ctx.endpoint_url(api["uris"]["GRAPHQL"])


def _ready(ctx, instance_id, cluster_arn, secret_arn, statements):
    """Wait for the writer and the Data API, then run ``statements`` in order."""
    rds = ctx.client("rds")
    rds_data = ctx.client("rds-data")
    _wait(ctx, lambda: _instance_status(rds, instance_id) == "available", "writer instance", 1500)
    _wait(ctx, lambda: _data_api_ready(rds_data, cluster_arn, secret_arn), "Data API", 300)
    for statement in statements:
        _sql(rds_data, cluster_arn, secret_arn, statement)


def _setup(ctx, prefix, sdl, resolvers, statements):
    """Cluster, role, API and tables; returns (graphql_url, cluster_arn, secret_arn)."""
    name = ctx.unique_name(prefix)
    tag = [{"Key": "sim2real", "Value": CHECK}]
    cluster_arn, secret_arn, instance_id = _database(ctx, name, tag)
    role_arn = _service_role(ctx, name, cluster_arn, secret_arn, tag)
    url = _api(ctx, name, role_arn, cluster_arn, secret_arn, sdl, resolvers)
    _ready(ctx, instance_id, cluster_arn, secret_arn, statements)
    return url, cluster_arn, secret_arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The rds insert utility quotes each values key as a column and binds every value as a parameter,
    so a camelCase column is written and a quote-laden value lands byte-for-byte in the row.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-rds-js.html
    """
    url, cluster_arn, secret_arn = _setup(
        ctx, "sim2real-xsvc-ins", SDL, {("Mutation", "addGadget"): RESOLVER},
        ['CREATE TABLE gadgets (id serial PRIMARY KEY, "ownerName" text NOT NULL, rank int NOT NULL)'],
    )
    rds_data = ctx.client("rds-data")
    mutation = "mutation($o: String!, $r: Int!) { addGadget(ownerName: $o, rank: $r) { id ownerName rank } }"
    out = _until_authorized(ctx, url, mutation, {"o": HOSTILE, "r": 7})
    assert not out.get("errors"), f"addGadget returned errors: {out.get('errors')!r}"
    row = out["data"]["addGadget"]
    assert row["ownerName"] == HOSTILE and row["rank"] == 7, f"RETURNING row was {row!r}"

    stored = json.loads(_sql(rds_data, cluster_arn, secret_arn,
                             'SELECT id, "ownerName", rank FROM gadgets ORDER BY id')["formattedRecords"])
    assert stored == [{"id": row["id"], "ownerName": HOSTILE, "rank": 7}], (
        f"the table holds {stored!r}, expected exactly the one inserted row"
    )
    tables = json.loads(_sql(rds_data, cluster_arn, secret_arn,
                             "SELECT count(*) AS n FROM pg_tables WHERE tablename = 'gadgets'")["formattedRecords"])
    assert tables == [{"n": 1}], f"the gadgets table count after the insert was {tables!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
