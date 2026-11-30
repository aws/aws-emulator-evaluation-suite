"""mysql-insert-then-select-duplicate-key-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-insert-then-select-duplicate-key-rejected"
GROUP = "rds-data-source"
SERVICES = ["appsync", "rds"]

_DB = "roster"

_SDL = """
type Member { id: Int name: String }
type Query { members: [Member] }
type Mutation { prepare: Boolean enroll(id: Int!, name: String!): Member }
schema { query: Query mutation: Mutation }
"""

_PREPARE = """
import { util } from '@aws-appsync/utils';
import { sql, createMySQLStatement } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(
    sql`CREATE TABLE IF NOT EXISTS members (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL)`);
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return true;
}
"""

# The insert and the select travel in one request; the select reads the row the insert wrote.
_ENROLL = """
import { util } from '@aws-appsync/utils';
import { insert, select, createMySQLStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  const values = { id: ctx.args.id, name: ctx.args.name };
  return createMySQLStatement(
    insert({ table: 'members', values }),
    select({ table: 'members', columns: ['id', 'name'], where: { id: { eq: values.id } }, limit: 1 }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[1][0];
}
"""

_MEMBERS = """
import { util } from '@aws-appsync/utils';
import { select, createMySQLStatement, toJsonObject } from '@aws-appsync/utils/rds';
export function request(ctx) {
  return createMySQLStatement(select({ table: 'members', columns: ['id', 'name'],
                                       orderBy: [{ column: 'id' }] }));
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return toJsonObject(ctx.result)[0];
}
"""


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
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.72.{i}.0/24", AvailabilityZone=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}]
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _drop_subnet(ec2, s))
        subnets.append(sid)
    group = ctx.unique_name("sim2real-xsvc-ins-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real",
                               SubnetIds=subnets, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))
    return group


def _cluster(ctx, rds, group):
    """An Aurora MySQL Serverless v2 cluster with one instance and the Data API enabled."""
    cluster_id = ctx.unique_name("sim2real-xsvc-ins-")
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


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An insert and a select sent together to Aurora MySQL run in that order, so the select
    returns the row just written; an insert refused for a duplicate key fails the field and
    leaves the table as it was, while the next free key succeeds.
    """
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    iam = ctx.client("iam")
    svc = ctx.client("appsync")

    group = _network(ctx, ec2, rds)
    cluster_arn, secret_arn = _cluster(ctx, rds, group)

    role = ctx.unique_name("sim2real-xsvc-ins-")[:64]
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

    api = svc.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-ins-"),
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
    for type_name, field, code in (("Mutation", "prepare", _PREPARE),
                                   ("Mutation", "enroll", _ENROLL),
                                   ("Query", "members", _MEMBERS)):
        svc.create_resolver(apiId=api_id, typeName=type_name, fieldName=field,
                            dataSourceName="aurora", code=code,
                            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"})

    uri = api["uris"]["GRAPHQL"]
    # Retried only until the service role and the new database answer.
    _settle(ctx, lambda: (_call(ctx, uri, key, "mutation { prepare }").get("data") or {})
            .get("prepare"), "the table being created through the data source", 300.0, 5.0)

    first = _call(ctx, uri, key, 'mutation { enroll(id: 7, name: "ada") { id name } }')
    assert first == {"data": {"enroll": {"id": 7, "name": "ada"}}}, (
        f"the select after the insert did not return the inserted row: {first!r}"
    )

    clash = _call(ctx, uri, key, 'mutation { enroll(id: 7, name: "bob") { id name } }')
    assert clash.get("data") == {"enroll": None}, f"a duplicate key still resolved: {clash!r}"
    errors = [(e.get("path"), e.get("errorType"), e.get("message")) for e in clash.get("errors", [])]
    duplicate = json.dumps(
        {"message": "Duplicate entry '7' for key 'members.PRIMARY'; Error code: 1062; SQLState: 23000"},
        separators=(",", ":"))
    assert errors == [(["enroll"], "400 Bad Request", f"RDSHttp:{duplicate}")], (
        f"the duplicate-key insert reported {errors!r}"
    )

    after_clash = _call(ctx, uri, key, "query { members { id name } }")
    assert after_clash == {"data": {"members": [{"id": 7, "name": "ada"}]}}, (
        f"the refused insert changed the table: {after_clash!r}"
    )

    second = _call(ctx, uri, key, 'mutation { enroll(id: 8, name: "bob") { id name } }')
    assert second == {"data": {"enroll": {"id": 8, "name": "bob"}}}, (
        f"the next free key did not insert and read back: {second!r}"
    )
    final = _call(ctx, uri, key, "query { members { id name } }")
    assert final == {"data": {"members": [{"id": 7, "name": "ada"}, {"id": 8, "name": "bob"}]}}, (
        f"the table after both inserts held {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
