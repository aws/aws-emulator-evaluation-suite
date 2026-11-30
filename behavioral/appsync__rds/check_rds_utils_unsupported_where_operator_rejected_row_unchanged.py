"""rds-utils-unsupported-where-operator-rejected-row-unchanged."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-utils-unsupported-where-operator-rejected-row-unchanged"
GROUP = "data-plane"
SERVICES = ["appsync", "rds"]

_DB = "harbor"

_SCHEMA = """
type Mutation { renameBoat(where: String!, name: String!): AWSJSON }
type Query { boatNames: AWSJSON }
schema { query: Query mutation: Mutation }
"""

# The request handler's line 4 builds the statement, so a refused condition names code.js:4.
_RENAME = """import { update, createPgStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  const where = JSON.parse(ctx.args.where);
  return createPgStatement(update({ table: 'boats', values: { name: ctx.args.name }, where, returning: ['id', 'name'] }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0];
}
"""


def _ignore_missing(fn, *codes: str):
    """A teardown calling ``fn``; any error other than the resource's not-found ``codes`` raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 20.0))


def _until_absent(ctx, read, label: str, seconds: float) -> None:
    """Read until the resource answers not-found, failing with ``label`` past the bound."""
    stop = time.monotonic() + _cap(ctx, seconds)
    wait = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("DBInstanceNotFound", "DBClusterNotFoundFault"):
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} was not deleted within {seconds}s")
        time.sleep(wait)
        wait = min(wait * 2, 20.0)


def _remove_writer(ctx, rds, ident: str) -> None:
    _ignore_missing(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True),
        "DBInstanceNotFound",
    )()
    _until_absent(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=ident), ident, 1200)


def _remove_cluster(ctx, rds, ident: str) -> None:
    _ignore_missing(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault",
    )()
    _until_absent(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=ident), ident, 900)


def _statement(data, arn: str, secret: str, text: str) -> dict:
    """One Data API statement; a freshly available cluster may still refuse briefly."""
    for n in range(10):
        try:
            return data.execute_statement(resourceArn=arn, secretArn=secret, database=_DB,
                                          sql=text, formatRecordsAs="JSON")
        except ClientError as exc:
            if n == 9 or exc.response["Error"]["Code"] not in (
                "DatabaseResumingException", "BadRequestException"
            ):
                raise
            time.sleep(min(2 ** (n + 1), 20))
    raise AssertionError("unreachable")


def _names(data, arn: str, secret: str) -> dict:
    rows = json.loads(_statement(data, arn, secret, "SELECT id, name FROM boats")["formattedRecords"])
    return {r["id"]: r["name"] for r in rows}


def _post(ctx, url: str, key: str, where: dict, name: str) -> dict:
    resp = requests.post(
        url, headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify,
        json={"query": "mutation R($w: String!, $n: String!) { renameBoat(where: $w, name: $n) }",
              "variables": {"w": json.dumps(where), "n": name}},
    )
    assert resp.status_code == 200, f"GraphQL HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A where condition naming an operator outside the rds module's documented set (in) fails the
    resolver with no SQL run, so the row keeps its value, while beginsWith on the same row updates it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-rds-js.html
    """
    rds = ctx.client("rds")
    data = ctx.client("rds-data")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    appsync = ctx.client("appsync")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    login = "harboradmin"
    pw = "Hb" + secrets.token_hex(16)
    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-rdsneg-cred-"),
        SecretString=json.dumps({"username": login, "password": pw}), Tags=tags_,
    )["ARN"]
    ctx.on_cleanup(_ignore_missing(
        lambda: sm.delete_secret(SecretId=secret, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    group = ctx.unique_name("sim2real-rdsneg-subnets-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real",
                               SubnetIds=ctx.network().subnet_ids, Tags=tags_)
    ctx.on_cleanup(_ignore_missing(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                                   "DBSubnetGroupNotFoundFault"))

    cluster = ctx.unique_name("sim2real-rdsneg-").lower().replace("_", "-")[:60]
    engine = rds.describe_db_engine_versions(Engine="aurora-postgresql", DefaultOnly=True)[
        "DBEngineVersions"][0]["EngineVersion"]
    arn = rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine="aurora-postgresql", EngineVersion=engine,
        DatabaseName=_DB, MasterUsername=login, MasterUserPassword=pw, EnableHttpEndpoint=True,
        StorageEncrypted=True, DBSubnetGroupName=group, Tags=tags_,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1},
    )["DBCluster"]["DBClusterArn"]
    ctx.on_cleanup(lambda: _remove_cluster(ctx, rds, cluster))

    writer = f"{cluster[:56]}-db"
    rds.create_db_instance(DBInstanceIdentifier=writer, DBClusterIdentifier=cluster,
                           Engine="aurora-postgresql", DBInstanceClass="db.serverless",
                           PubliclyAccessible=False, Tags=tags_)
    ctx.on_cleanup(lambda: _remove_writer(ctx, rds, writer))
    stop, wait = time.monotonic() + _cap(ctx, 1200), 2.0
    while (state := rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
            "DBInstanceStatus"]) != "available":
        assert time.monotonic() < stop, f"writer {writer} stayed {state!r}"
        time.sleep(wait)
        wait = min(wait * 2, 20.0)

    _statement(data, arn, secret, "CREATE TABLE boats (id INT PRIMARY KEY, name TEXT NOT NULL)")
    _statement(data, arn, secret,
               "INSERT INTO boats (id, name) VALUES (1, 'kestrel'), (2, 'osprey'), (3, 'heron')")

    role = ctx.unique_name("sim2real-rdsneg-ds-")
    role_arn = iam.create_role(
        RoleName=role, Tags=tags_,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="sql", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret},
            {"Effect": "Allow", "Action": "rds-data:ExecuteStatement", "Resource": arn},
        ]}))
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName="sql"),
                                   "NoSuchEntity"))

    api = appsync.create_graphql_api(name=ctx.unique_name("sim2real-rdsneg-gql-"),
                                     authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id),
                                   "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    stop = time.monotonic() + _cap(ctx, 120)
    while (sc := appsync.get_schema_creation_status(apiId=api_id))["status"] != "SUCCESS":
        assert sc["status"] != "FAILED" and time.monotonic() < stop, f"schema: {sc!r}"
        time.sleep(2)
    appsync.create_data_source(
        apiId=api_id, name="harbor", type="RELATIONAL_DATABASE", serviceRoleArn=role_arn,
        relationalDatabaseConfig={"relationalDatabaseSourceType": "RDS_HTTP_ENDPOINT",
                                  "rdsHttpEndpointConfig": {
                                      "awsRegion": ctx.region, "dbClusterIdentifier": arn,
                                      "databaseName": _DB, "awsSecretStoreArn": secret}},
    )
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="renameBoat",
                            dataSourceName="harbor", code=_RENAME,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Positive control on another row; retried while AppSync cannot yet assume the new role.
    for n in range(10):
        ok = _post(ctx, url, key, {"name": {"beginsWith": "kes"}}, "kestrel-ii")
        if "errors" not in ok:
            break
        assert n < 9, f"the control rename kept failing: {ok['errors']!r}"
        time.sleep(min(2 ** (n + 1), 20))
    assert json.loads(ok["data"]["renameBoat"]) == [{"id": 1, "name": "kestrel-ii"}], (
        f"the beginsWith rename returned {ok['data']['renameBoat']!r}"
    )

    refused = _post(ctx, url, key, {"name": {"in": ["osprey"]}}, "osprey-ii")
    errors = refused.get("errors")
    assert errors and len(errors) == 1, f"the in-operator rename answered {refused!r}, not one error"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == ("Code", "code.js:4:10: Unsupported condition name.in."), (
        f"the in-operator rename failed with {got!r}"
    )
    assert refused.get("data") == {"renameBoat": None}, f"refused rename returned data {refused!r}"

    assert _names(data, arn, secret) == {1: "kestrel-ii", 2: "osprey", 3: "heron"}, (
        f"after the refused rename the table holds {_names(data, arn, secret)!r}"
    )

    again = _post(ctx, url, key, {"name": {"beginsWith": "osp"}}, "osprey-ii")
    assert "errors" not in again, f"the supported-operator rename answered {again.get('errors')!r}"
    assert json.loads(again["data"]["renameBoat"]) == [{"id": 2, "name": "osprey-ii"}], (
        f"the supported-operator rename returned {again['data']['renameBoat']!r}"
    )
    assert _names(data, arn, secret) == {1: "kestrel-ii", 2: "osprey-ii", 3: "heron"}, (
        f"after the supported rename the table holds {_names(data, arn, secret)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
