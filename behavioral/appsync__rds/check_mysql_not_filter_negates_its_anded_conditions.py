"""mysql-not-filter-negates-its-anded-conditions."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-not-filter-negates-its-anded-conditions"
GROUP = "rds-data-source"
SERVICES = ["appsync", "rds"]

_DB = "people"

_SDL = """
type Person { id: Int name: String }
type Query { everyone: [Person] excluding(name: String!, minId: Int!): [Person] }
type Mutation { prepare: Boolean seed(id: Int!, name: String!): Boolean }
schema { query: Query mutation: Mutation }
"""

_PREPARE = """
import { util } from '@aws-appsync/utils';
import { sql, createMySQLStatement } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(
    sql`CREATE TABLE IF NOT EXISTS persons (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL)`);
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return true;
}
"""

_SEED = """
import { util } from '@aws-appsync/utils';
import { insert, createMySQLStatement } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(insert({ table: 'persons', values: { id: ctx.args.id, name: ctx.args.name } }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return true;
}
"""

_EVERYONE = """
import { util } from '@aws-appsync/utils';
import { select, createMySQLStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(select({ table: 'persons', columns: ['id', 'name'],
                                       orderBy: [{ column: 'id' }] }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0];
}
"""

_EXCLUDING = """
import { util } from '@aws-appsync/utils';
import { select, createMySQLStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(select({
    table: 'persons', columns: ['id', 'name'], orderBy: [{ column: 'id' }],
    where: { not: [ { name: { eq: ctx.args.name } }, { id: { ge: ctx.args.minId } } ] },
  }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0];
}
"""

_ROWS = [(1, "ada"), (2, "bob"), (3, "ada"), (4, "cyd"), (5, "ada")]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, probe, what, limit_s, step_s=2.0):
    """Poll ``probe`` until truthy, within ``limit_s`` and the runner's remaining time."""
    left = ctx.time_left()
    budget = limit_s if left is None else max(30.0, min(limit_s, left - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if last:
            return last
        time.sleep(step_s)
    raise AssertionError(f"{what} not reached in {budget:.0f}s; last value {last!r}")


def _gone(ctx, read, missing_code, what):
    """Bounded wait until ``read()`` raises ``missing_code``."""

    def absent():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing_code:
                return True
            raise
        return False

    _settle(ctx, absent, what, 1200.0, step_s=10.0)


def _drop_subnet(ec2, subnet_id):
    """Delete a subnet, waiting out the database's network interfaces as they detach."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _network(ctx, ec2, rds):
    """A private VPC with two subnets in zones that offer db.serverless, and its subnet group."""
    offered = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine="aurora-mysql", DBInstanceClass="db.serverless"):
        for opt in page["OrderableDBInstanceOptions"]:
            offered.update(z["Name"] for z in opt["AvailabilityZones"])
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"fewer than two zones offer db.serverless: {zones!r}"

    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.71.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}]
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s))
        subnets.append(sid)
    group = ctx.unique_name("sim2real-xsvc-notf-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real",
                               SubnetIds=subnets, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))
    return group


def _cluster(ctx, rds, group):
    """An Aurora MySQL Serverless v2 cluster with one instance and the Data API enabled."""
    cluster_id = ctx.unique_name("sim2real-xsvc-notf-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    made = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-mysql", MasterUsername="appadmin",
        ManageMasterUserPassword=True, DatabaseName=_DB, DBSubnetGroupName=group,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=tag,
    )["DBCluster"]

    def drop_cluster():
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
        _gone(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
              "DBClusterNotFoundFault", "cluster deletion")

    ctx.on_cleanup(_teardown(drop_cluster, "DBClusterNotFoundFault"))

    instance_id = f"{cluster_id}-i1"
    rds.create_db_instance(DBInstanceIdentifier=instance_id, DBClusterIdentifier=cluster_id,
                           Engine="aurora-mysql", DBInstanceClass="db.serverless", Tags=tag)

    def drop_instance():
        rds.delete_db_instance(DBInstanceIdentifier=instance_id)
        _gone(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
              "DBInstanceNotFound", "instance deletion")

    ctx.on_cleanup(_teardown(drop_instance, "DBInstanceNotFound"))

    _settle(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)
            ["DBInstances"][0]["DBInstanceStatus"] == "available", "instance available", 1500.0, 15.0)
    rds.enable_http_endpoint(ResourceArn=made["DBClusterArn"])
    final = _settle(ctx, lambda: next(
        (c for c in rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"]
         if c["Status"] == "available" and c.get("HttpEndpointEnabled")), None),
        "cluster available with the Data API enabled", 900.0, 10.0)
    return final["DBClusterArn"], final["MasterUserSecret"]["SecretArn"]


def _call(ctx, uri, key, query):
    url, extra = ctx.endpoint_route(uri)
    resp = requests.post(url, json={"query": query}, timeout=60, verify=ctx.http_verify,
                         headers={"x-api-key": key, **extra})
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A select whose where is a not array returns exactly the rows outside NOT(a AND b) from an
    Aurora MySQL cluster: rows matching both conditions are excluded, rows matching one are kept.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-modules-js.html
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    iam = ctx.client("iam")
    svc = ctx.client("appsync")

    group = _network(ctx, ec2, rds)
    cluster_arn, secret_arn = _cluster(ctx, rds, group)

    role = ctx.unique_name("sim2real-xsvc-notf-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["rds-data:ExecuteStatement",
                                       "rds-data:BatchExecuteStatement"], "Resource": cluster_arn},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="data", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="data"),
                             "NoSuchEntity"))

    api = svc.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-notf-"),
                                 authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    svc.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _settle(ctx, lambda: svc.get_schema_creation_status(apiId=api_id)["status"] == "SUCCESS",
            "schema creation SUCCESS", 120.0)
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    svc.create_data_source(
        apiId=api_id, name="aurora", type="RELATIONAL_DATABASE", serviceRoleArn=role_arn,
        relationalDatabaseConfig={
            "relationalDatabaseSourceType": "RDS_HTTP_ENDPOINT",
            "rdsHttpEndpointConfig": {"awsRegion": ctx.region, "dbClusterIdentifier": cluster_arn,
                                      "databaseName": _DB, "awsSecretStoreArn": secret_arn}})
    for type_name, field, code in (("Mutation", "prepare", _PREPARE), ("Mutation", "seed", _SEED),
                                   ("Query", "everyone", _EVERYONE),
                                   ("Query", "excluding", _EXCLUDING)):
        svc.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                            dataSourceName="aurora", code=code,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})

    uri = api["uris"]["GRAPHQL"]
    # Retried only until the service role and the new database answer.
    _settle(ctx, lambda: (_call(ctx, uri, key, "mutation { prepare }").get("data") or {})
            .get("prepare"), "the table being created through the data source", 300.0, 5.0)
    for rid, name in _ROWS:
        out = _call(ctx, uri, key, f'mutation {{ seed(id: {rid}, name: "{name}") }}')
        assert out == {"data": {"seed": True}}, f"seeding row {rid} answered {out!r}"

    everyone = _call(ctx, uri, key, "query { everyone { id name } }")
    assert everyone == {"data": {"everyone": [{"id": i, "name": n} for i, n in _ROWS]}}, (
        f"the unfiltered select returned {everyone!r}"
    )

    both = _call(ctx, uri, key, 'query { excluding(name: "ada", minId: 2) { id name } }')
    kept = [{"id": i, "name": n} for i, n in _ROWS if not (n == "ada" and i >= 2)]
    assert both == {"data": {"excluding": kept}}, (
        f"NOT(name = 'ada' AND id >= 2) returned {both!r}, expected rows {[r['id'] for r in kept]}"
    )

    one = _call(ctx, uri, key, 'query { excluding(name: "bob", minId: 3) { id name } }')
    assert one == {"data": {"excluding": [{"id": i, "name": n} for i, n in _ROWS]}}, (
        f"NOT(name = 'bob' AND id >= 3) matches no row, yet the select returned {one!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
