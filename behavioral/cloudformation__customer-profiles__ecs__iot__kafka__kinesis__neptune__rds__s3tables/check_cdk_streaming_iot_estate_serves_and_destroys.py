"""cdk-streaming-iot-estate-serves-and-destroys."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from botocore.config import Config
from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "cdk-streaming-iot-estate-serves-and-destroys"
GROUP = "deploy"
SERVICES = ["autoscaling", "cloudformation", "customer-profiles", "ec2", "ecs", "events", "iam",
            "iot", "iot-data", "kafka", "kinesis", "lambda", "logs", "neptune", "rds", "s3",
            "s3tables", "secretsmanager"]

_APP = "cdk_streaming_iot_estate"
_REGION = "us-east-1"  # region-pinned: the estate is the us-east-1 deployment it reproduces
# --ci keeps the CLI off a TTY; --no-notices / --no-version-reporting keep it off the network.
_CDK_FLAGS = ("--ci", "--no-version-reporting", "--no-notices")

_BOOTSTRAP_TIMEOUT_S = 900.0
_DEPLOY_TIMEOUT_S = 4800.0
_DESTROY_TIMEOUT_S = 3600.0
#: The runner's teardown budget for this suite (its heavy members' 1800 s) less a margin. Teardown
#: bounds its own waits by it: ctx.time_left() counts down the run's budget, not the teardown's.
_TEARDOWN_S = 1740.0
#: Teardown time held back from the stack deletes for the steps after them.
_AFTER_STACKS_S = 420.0
_POLL_S = 2.0

_PARTS = ("AppRoles", "Connect", "S3Etl", "Iot", "EventBridge", "Ecs", "Kinesis", "RdsDms", "Msk",
          "Neptune")
#: The interface endpoint services the estate places in every one of its VPC zones.
_ENDPOINT_SERVICES = ("iot.data", "ecs", "ecs-agent", "ecs-telemetry")
#: The seeded ETL objects, in key order, and one body read back exactly.
_SEED_KEYS = ["raw/orders_2026_01.csv", "raw/orders_2026_02.csv", "raw/orders_2026_03.csv"]
_SEED_BODY = b"order_id,customer_id,total\n4,42,42.00\n5,17,18.99\n"
#: The operator role's managed policies: read-only access, never write or administrator access.
_OPERATOR_POLICIES = ["ReadOnlyAccess"]
#: The read-only role's AWS managed policies, sorted; it also holds the app's S3 Vectors policy.
_READONLY_POLICIES = ["AmazonS3TablesReadOnlyAccess", "ReadOnlyAccess"]
#: The lifecycle state of an Auto Scaling group member that serves.
_IN_SERVICE = "InService"


@tags("axis:happy-path", "cap:c2", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane",
      "concern:deploy", "concern:e2e", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data", "resource:account-singleton:iot-indexing",
      "resource:account-singleton:iot-logging")
def run(ctx) -> None:
    """A ten-stack streaming and IoT CDK estate deploys whole, serves, and destroys without residue.

    Profiles, seeds, shadow, bus, container instance, stream, tables, topic and graph serve; a
    missing shadow, an undefined search key, malformed detail and a missing namespace are refused.
    """
    ctx.verify_account_safety()
    require_tools("cdk", "node")

    account = ctx.client("sts", region=_REGION).get_caller_identity()["Account"]
    ec2 = ctx.client("ec2", region=_REGION)

    qualifier = ctx.unique_name("q")[:10]
    prefix = ctx.unique_name("sim2real-sio-")
    state: dict[str, Any] = {
        "account": account,
        "qualifier": qualifier,
        "toolkit": ctx.unique_name("sim2real-cdktk-"),
        "staging": f"cdk-{qualifier}-assets-{account}-{_REGION}",
        "stacks": {part: f"{prefix}-{part}" for part in _PARTS},
        "resources": {},
        "prior_iot": _iot_settings(ctx.client("iot", region=_REGION)),
        "thing": None,
    }
    work = _stage_app(ctx, _APP)
    # Registered before anything exists, so a run that fails anywhere still reaps all of it.
    ctx.on_cleanup(lambda: _teardown(ctx, state))

    azs = _endpoint_zones(ctx, ec2)
    assert len(azs) >= 2, f"fewer than two zones host every one of {_ENDPOINT_SERVICES}: {azs!r}"
    context = {
        "account": account, "region": _REGION, "prefix": prefix, "qualifier": qualifier,
        "azs": ",".join(azs), "s3_prefix_list": _s3_prefix_list(ctx, ec2),
    }
    stacks = state["stacks"]

    _bootstrap(ctx, state)
    try:
        _cdk(ctx, work, ["deploy", "--all", "--require-approval", "never", "--concurrency", "10",
                         "--tags", f"sim2real={CHECK}"], context, timeout_s=_DEPLOY_TIMEOUT_S)
    finally:
        _record_resources(ctx, state)

    # 1. every stack of the estate is CREATE_COMPLETE.
    cfn = ctx.client("cloudformation", region=_REGION)
    outputs: dict[str, dict[str, str]] = {}
    for part, name in stacks.items():
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        assert stack["StackStatus"] == "CREATE_COMPLETE", (
            f"stack {name!r} is {stack['StackStatus']!r}, expected CREATE_COMPLETE"
        )
        outputs[part] = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    state["thing"] = outputs["Iot"]["ThingName"]

    _assert_app_roles(ctx, outputs["AppRoles"])
    _assert_profiles_lookup(ctx, outputs["Connect"])
    _assert_seed_objects(ctx, outputs["S3Etl"])
    _assert_thing_shadow_and_endpoint(ctx, outputs["Iot"])
    _assert_bus_and_export_role(ctx, outputs["EventBridge"])
    _assert_container_instance_registers(ctx, outputs["Ecs"])
    _assert_stream_round_trip(ctx, outputs["Kinesis"])
    _assert_mysql_instance(ctx, outputs["RdsDms"])
    _assert_table_bucket_serves(ctx, outputs["RdsDms"])
    _assert_kafka_cluster_and_topic(ctx, outputs["Msk"])
    _assert_graph_loads_and_answers(ctx, outputs["Neptune"])

    # 2. destroy removes every stack and what each owns; the app retains nothing.
    _cdk(ctx, work, ["destroy", "--all", "--force"], context, timeout_s=_DESTROY_TIMEOUT_S)
    for name in stacks.values():
        gone = _error(f"DescribeStacks on destroyed stack {name}",
                      lambda name=name: cfn.describe_stacks(StackName=name))
        assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"after `cdk destroy --all`, DescribeStacks on {name!r} returned {gone!r}"
        )
    _assert_owned_resources_gone(ctx, outputs)


def _role_holds(iam, role: str) -> dict:
    """`role`'s trust principals, AWS and customer managed policy names, and inline count."""
    statements = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"]
    arns = [entry["PolicyArn"]
            for listing in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
            for entry in listing["AttachedPolicies"]]
    return {"trust": [statement["Principal"] for statement in statements],
            "aws": sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" in a),
            "customer": sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" not in a),
            "inline": len(iam.list_role_policies(RoleName=role)["PolicyNames"])}


def _assert_app_roles(ctx, out) -> None:
    """The app roles read only: the operator may not create users, Bedrock's role holds nothing."""
    iam = ctx.client("iam", region=_REGION)

    def holds(role: str) -> dict:
        """`_role_holds` without the trust principals."""
        return {k: v for k, v in _role_holds(iam, role).items() if k != "trust"}

    readonly = holds(out["ReadOnlyRoleName"])
    want = {"aws": _READONLY_POLICIES, "customer": [out["VectorsPolicyName"]], "inline": 0}
    assert readonly == want, f"the read-only role holds {readonly!r}, expected {want!r}"
    bedrock = _role_holds(iam, out["BedrockRoleName"])
    assert bedrock == _service_role_holding_nothing("bedrock.amazonaws.com"), (
        f"the Bedrock role trusts and holds {bedrock!r}, expected to trust only "
        f"bedrock.amazonaws.com and to hold no policy"
    )

    operator = out["AdminRoleName"]
    held = holds(operator)
    assert held == {"aws": _OPERATOR_POLICIES, "customer": [], "inline": 0}, (
        f"role {operator!r} holds {held!r}"
    )
    arn = iam.get_role(RoleName=operator)["Role"]["Arn"]
    results = iam.simulate_principal_policy(
        PolicySourceArn=arn, ActionNames=["iam:CreateUser", "s3:ListAllMyBuckets"])
    decisions = {r["EvalActionName"]: r["EvalDecision"] for r in results["EvaluationResults"]}
    assert decisions == {"iam:CreateUser": "implicitDeny", "s3:ListAllMyBuckets": "allowed"}, (
        f"role {operator!r} evaluates to {decisions!r}"
    )


def _service_role_holding_nothing(service: str) -> dict:
    """What `_role_holds` reads for a role that trusts only `service` and holds no policy."""
    return {"trust": [{"Service": service}], "aws": [], "customer": [], "inline": 0}


def _assert_profiles_lookup(ctx, out) -> None:
    """A profile created for one account number is found by it, and the other is not.

    A raw field name as the search key is refused.
    """
    cp = ctx.client("customer-profiles", region=_REGION)
    domain = out["ProfilesDomainName"]
    first, second = out["AccountId1"], out["AccountId2"]
    got = cp.get_domain(DomainName=domain)
    assert got["DefaultExpirationDays"] == 366, f"domain {domain!r}: {got!r}"
    assert _search(cp, domain, "_account", first) == [], f"{first!r} found before it was created"

    profile_id = cp.create_profile(DomainName=domain, AccountNumber=first)["ProfileId"]
    items = _poll_until(ctx, lambda: _search(cp, domain, "_account", first),
                        lambda found: len(found) == 1, timeout_s=60.0,
                        description=f"the profile for {first} to be searchable")
    assert [(i["ProfileId"], i["AccountNumber"]) for i in items] == [(profile_id, first)], (
        f"_account search for {first!r} returned {items!r}, expected profile {profile_id!r}"
    )
    assert _search(cp, domain, "_account", second) == [], f"{second!r} found but never created"

    refused = _error("SearchProfiles by a raw field name", lambda: cp.search_profiles(
        DomainName=domain, KeyName="AccountNumber", Values=[first]))
    assert refused == ("ResourceNotFoundException",
                       "KeyName AccountNumber is not defined in the domain"), (
        f"SearchProfiles with KeyName AccountNumber returned {refused!r}"
    )


def _search(cp, domain: str, key: str, value: str) -> list[dict]:
    """Every profile `key` = `value` finds; SearchProfiles has no paginator."""
    items: list[dict] = []
    kwargs: dict[str, Any] = {"DomainName": domain, "KeyName": key, "Values": [value]}
    while True:
        page = cp.search_profiles(**kwargs)
        items.extend(page.get("Items") or [])
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _assert_seed_objects(ctx, out) -> None:
    """The bucket deployment seeded exactly the three CSV files, byte for byte."""
    s3 = ctx.client("s3", region=_REGION)
    bucket = out["ETLBucketName"]
    keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket) for o in page.get("Contents", []))
    assert keys == _SEED_KEYS, f"bucket {bucket!r} holds {keys!r}, expected {_SEED_KEYS!r}"
    body = s3.get_object(Bucket=bucket, Key=_SEED_KEYS[1])["Body"].read()
    assert body == _SEED_BODY, f"{_SEED_KEYS[1]} holds {body!r}"
    assert out["SomeFolderName"] == "converted/", out


def _assert_thing_shadow_and_endpoint(ctx, out) -> None:
    """The thing has no shadow until one is reported; the data endpoint is IPv4-only and private."""
    iot = ctx.client("iot", region=_REGION)
    iot_data = ctx.client("iot-data", region=_REGION)
    thing = out["ThingName"]
    assert iot.describe_thing(thingName=thing)["thingName"] == thing

    missing = _error("GetThingShadow before any update",
                     lambda: iot_data.get_thing_shadow(thingName=thing))
    assert missing == ("ResourceNotFoundException", f"No shadow exists with name: '{thing}'"), (
        f"GetThingShadow on {thing!r} before any update returned {missing!r}"
    )
    marker = ctx.unique_name("reported-")
    iot_data.update_thing_shadow(
        thingName=thing, payload=json.dumps({"state": {"reported": {"marker": marker}}}).encode())
    shadow = json.loads(iot_data.get_thing_shadow(thingName=thing)["payload"].read())
    assert shadow["state"] == {"reported": {"marker": marker}} and shadow["version"] == 1, (
        f"the shadow of {thing!r} reads {shadow!r}"
    )
    iot_data.delete_thing_shadow(thingName=thing)

    endpoint = ctx.client("ec2", region=_REGION).describe_vpc_endpoints(
        VpcEndpointIds=[out["VPCEndpoint"]])["VpcEndpoints"][0]
    seen = {k: endpoint.get(k) for k in ("VpcEndpointType", "ServiceName", "State",
                                         "IpAddressType", "PrivateDnsEnabled", "VpcId")}
    assert seen == {"VpcEndpointType": "Interface",
                    "ServiceName": f"com.amazonaws.{_REGION}.iot.data",
                    "State": "available", "IpAddressType": "ipv4", "PrivateDnsEnabled": False,
                    "VpcId": out["VpcId"]}, f"the IoT data endpoint is {seen!r}"


def _assert_bus_and_export_role(ctx, out) -> None:
    """The bus accepts a well-formed event and refuses malformed detail in the same batch.

    The export role may write, but not read, the export bucket.
    """
    bus = out["EventBusName"]
    result = ctx.client("events", region=_REGION).put_events(Entries=[
        {"Source": "sim2real.health", "DetailType": "AWS Health Event", "EventBusName": bus,
         "Detail": json.dumps({"eventTypeCode": "AWS_EC2_OPERATIONAL_ISSUE"})},
        {"Source": "sim2real.health", "DetailType": "AWS Health Event", "EventBusName": bus,
         "Detail": "not json"},
    ])
    good, bad = result["Entries"]
    assert result["FailedEntryCount"] == 1 and good.get("EventId") and "ErrorCode" not in good, (
        f"PutEvents to {bus!r} returned {result!r}"
    )
    assert (bad.get("ErrorCode"), bad.get("ErrorMessage"), bad.get("EventId")) == (
        "MalformedDetail", "Detail is malformed.", None), f"the malformed entry returned {bad!r}"

    iam = ctx.client("iam", region=_REGION)
    arn = iam.get_role(RoleName=out["HealthRoleName"])["Role"]["Arn"]
    partition = arn.split(":")[1]
    obj = f"arn:{partition}:s3:::{out['ExportBucketName']}/export.json"
    # Each action is simulated on its own resource type: against an S3 object ARN the simulator
    # denies health:DescribeEvents even under Resource "*".
    decisions = {
        r["EvalActionName"]: r["EvalDecision"]
        for actions, resource in ((["s3:PutObject", "s3:GetObject"], obj),
                                  (["health:DescribeEvents"], "*"))
        for r in iam.simulate_principal_policy(
            PolicySourceArn=arn, ActionNames=actions, ResourceArns=[resource])["EvaluationResults"]
    }
    assert decisions == {"s3:PutObject": "allowed", "s3:GetObject": "implicitDeny",
                         "health:DescribeEvents": "allowed"}, (
        f"the export role evaluates to {decisions!r}"
    )


def _assert_container_instance_registers(ctx, out) -> None:
    """The ASG's one instance joins the cluster with a connected agent, IMDSv2 and no public IP."""
    ecs = ctx.client("ecs", region=_REGION)
    cluster = out["ClusterName"]
    arns = _poll_until(
        ctx, lambda: ecs.list_container_instances(cluster=cluster, status="ACTIVE")[
            "containerInstanceArns"],
        lambda found: len(found) == 1, timeout_s=900.0,
        description=f"one container instance in {cluster}")
    assert len(arns) == 1, f"cluster {cluster!r} has container instances {arns!r}"
    instance = _poll_until(
        ctx, lambda: ecs.describe_container_instances(
            cluster=cluster, containerInstances=arns)["containerInstances"][0],
        lambda i: i["agentConnected"], timeout_s=300.0,
        description=f"the agent in {cluster} to connect")
    assert instance["agentConnected"] and instance["status"] == "ACTIVE", instance

    asg = ctx.client("autoscaling", region=_REGION).describe_auto_scaling_groups(
        AutoScalingGroupNames=[out["ASGName"]])["AutoScalingGroups"][0]
    asg_members = [(m["InstanceId"], m["LifecycleState"]) for m in asg["Instances"]]
    assert asg_members == [(instance["ec2InstanceId"], _IN_SERVICE)], (
        f"ASG {out['ASGName']!r} holds {asg_members!r}; the cluster's instance is "
        f"{instance['ec2InstanceId']!r}"
    )
    ec2_instance = ctx.client("ec2", region=_REGION).describe_instances(
        InstanceIds=[instance["ec2InstanceId"]])["Reservations"][0]["Instances"][0]
    tokens = ec2_instance["MetadataOptions"]["HttpTokens"]
    assert tokens == "required", f"the container instance's IMDS HttpTokens are {tokens!r}"
    assert ec2_instance["VpcId"] == out["VpcId"] and "PublicIpAddress" not in ec2_instance, (
        f"instance {instance['ec2InstanceId']!r} is in {ec2_instance['VpcId']!r} with public IP "
        f"{ec2_instance.get('PublicIpAddress')!r}"
    )
    providers = ecs.describe_clusters(clusters=[cluster])["clusters"][0]["capacityProviders"]
    assert providers == [out["CapacityProviderName"]], f"{cluster!r} has providers {providers!r}"


def _assert_stream_round_trip(ctx, out) -> None:
    """A record put to the stream reads back from its shard at its sequence number."""
    kinesis = ctx.client("kinesis", region=_REGION)
    stream = out["KinesisStreamName"]
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    seen = {k: summary[k] for k in ("StreamStatus", "OpenShardCount", "RetentionPeriodHours")}
    assert seen == {"StreamStatus": "ACTIVE", "OpenShardCount": 1, "RetentionPeriodHours": 24}, (
        f"stream {stream!r} is {seen!r}"
    )
    data = json.dumps({"marker": ctx.unique_name("record-")}).encode()
    put = kinesis.put_record(StreamName=stream, Data=data, PartitionKey="device-1")
    cursor = {"iterator": kinesis.get_shard_iterator(
        StreamName=stream, ShardId=put["ShardId"], ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=put["SequenceNumber"])["ShardIterator"]}

    def read() -> list[dict]:
        # GetRecords may answer empty before the record; follow NextShardIterator until it shows.
        page = kinesis.get_records(ShardIterator=cursor["iterator"], Limit=1)
        cursor["iterator"] = page["NextShardIterator"]
        return page["Records"]

    records = _poll_until(ctx, read, bool, timeout_s=60.0,
                          description=f"the record at {put['SequenceNumber']} in {stream}")
    got = [(r["SequenceNumber"], r["PartitionKey"], r["Data"]) for r in records]
    assert got == [(put["SequenceNumber"], "device-1", data)], (
        f"GetRecords at {put['SequenceNumber']!r} returned {got!r}"
    )
    role = _role_holds(ctx.client("iam", region=_REGION), out["FirehoseRoleName"])
    # The role's read grants on the stream, the sink and Glue are its one inline policy.
    want = {"trust": [{"Service": "firehose.amazonaws.com"}], "aws": [], "customer": [],
            "inline": 1}
    assert role == want, f"the delivery role trusts and holds {role!r}, expected {want!r}"


def _assert_mysql_instance(ctx, out) -> None:
    """MySQL 8.0 runs privately with ROW binlogs, its secret names it, and DMS's role is bare."""
    role = _role_holds(ctx.client("iam", region=_REGION), out["ZeroETLRoleName"])
    assert role == _service_role_holding_nothing("dms.amazonaws.com"), (
        f"the DMS role trusts and holds {role!r}, expected to trust only dms.amazonaws.com and to "
        f"hold no policy"
    )
    rds = ctx.client("rds", region=_REGION)
    instance = _poll_until(
        ctx, lambda: rds.describe_db_instances(
            DBInstanceIdentifier=out["MySQLInstanceId"])["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available", timeout_s=900.0,
        description=f"database instance {out['MySQLInstanceId']} to be available")
    seen = {k: instance.get(k) for k in ("DBInstanceStatus", "Engine", "DBName",
                                         "PubliclyAccessible", "AllocatedStorage")}
    assert seen == {"DBInstanceStatus": "available", "Engine": "mysql", "DBName": "testdb",
                    "PubliclyAccessible": False, "AllocatedStorage": 20}, (
        f"database instance {out['MySQLInstanceId']!r} is {seen!r}"
    )
    assert instance["EngineVersion"].startswith("8.0."), instance["EngineVersion"]
    assert instance["Endpoint"]["Address"] == out["MySQLEndpoint"], (
        f"the instance endpoint {instance['Endpoint']['Address']!r} differs from the output "
        f"{out['MySQLEndpoint']!r}"
    )
    group = instance["DBParameterGroups"][0]["DBParameterGroupName"]
    params = {p["ParameterName"]: p.get("ParameterValue")
              for page in rds.get_paginator("describe_db_parameters").paginate(
                  DBParameterGroupName=group, Source="user")
              for p in page["Parameters"]}
    assert params == {"binlog_format": "ROW", "binlog_row_image": "FULL"}, (
        f"parameter group {group!r} sets {params!r}"
    )
    secret = json.loads(ctx.client("secretsmanager", region=_REGION).get_secret_value(
        SecretId=out["MySQLSecretArn"])["SecretString"])
    attached = {k: secret.get(k) for k in ("engine", "host", "port", "username")}
    assert attached == {"engine": "mysql", "host": out["MySQLEndpoint"], "port": instance["Endpoint"]["Port"],
                        "username": "admin"}, (
        f"the attached secret's connection fields are {attached!r}, expected the instance's"
    )


def _assert_table_bucket_serves(ctx, out) -> None:
    """A table in a missing namespace is refused; in a created one it is created and read back.

    Both are then removed so the stack can delete the table bucket.
    """
    s3t = ctx.client("s3tables", region=_REGION)
    bucket_arn = out["S3TablesBucketArn"]
    namespace = ctx.unique_name("sales_").replace("-", "_")
    table = "orders"
    refused = _error("CreateTable in a missing namespace", lambda: s3t.create_table(
        tableBucketARN=bucket_arn, namespace=namespace, name=table, format="ICEBERG"))
    assert refused == ("NotFoundException", "The specified namespace does not exist."), (
        f"CreateTable in the missing namespace {namespace!r} returned {refused!r}"
    )
    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=[namespace])
    s3t.create_table(tableBucketARN=bucket_arn, namespace=namespace, name=table, format="ICEBERG")
    got = s3t.get_table(tableBucketARN=bucket_arn, namespace=namespace, name=table)
    assert (got["name"], got["namespace"], got["format"]) == (table, [namespace], "ICEBERG"), got
    # ListTables trails GetTable by seconds, so the listing is polled.
    listed = _poll_until(
        ctx, lambda: [t["name"] for t in s3t.list_tables(tableBucketARN=bucket_arn)["tables"]],
        lambda names: names == [table], timeout_s=60.0,
        description=f"table bucket {bucket_arn} to list {table}")
    assert listed == [table], f"table bucket {bucket_arn!r} lists {listed!r}"
    _empty_table_bucket(ctx, bucket_arn)


def _assert_kafka_cluster_and_topic(ctx, out) -> None:
    """The cluster is active with IAM SASL on two brokers, and the topic has its declared shape."""
    kafka = ctx.client("kafka", region=_REGION)
    arn = out["ClusterArn"]
    info = kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    provisioned = info["Provisioned"]
    seen = {
        "state": info["State"],
        "brokers": provisioned["NumberOfBrokerNodes"],
        "type": provisioned["BrokerNodeGroupInfo"]["InstanceType"],
        "iam": provisioned["ClientAuthentication"]["Sasl"]["Iam"]["Enabled"],
        "transit": provisioned["EncryptionInfo"]["EncryptionInTransit"]["ClientBroker"],
    }
    assert seen == {"state": "ACTIVE", "brokers": 2, "type": "kafka.m5.large", "iam": True,
                    "transit": "TLS"}, f"cluster {arn!r} is {seen!r}"
    brokers = kafka.get_bootstrap_brokers(ClusterArn=arn)["BootstrapBrokerStringSaslIam"]
    ports = [b.rsplit(":", 1)[-1] for b in brokers.split(",")]
    assert len(ports) == 2 and len(set(ports)) == 1 and ports[0].isdigit(), (
        f"the IAM bootstrap brokers are {brokers!r}")

    def describe_topic() -> dict | None:
        # The topic's metadata can trail the stack's completion; only not-found is waited out.
        try:
            return kafka.describe_topic(ClusterArn=arn, TopicName=out["TopicName"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return None

    topic = _poll_until(ctx, describe_topic, bool, timeout_s=120.0,
                        description=f"topic {out['TopicName']} to be readable")
    assert topic, f"topic {out['TopicName']!r} of cluster {arn!r} is not found"
    shape = (topic["TopicName"], topic["PartitionCount"], topic["ReplicationFactor"])
    assert shape == ("app-events", 3, 2), f"topic {out['TopicName']!r} is {topic!r}"


def _assert_graph_loads_and_answers(ctx, out) -> None:
    """The bulk loader loads the seeded graph, which then counts and paths as seeded."""
    function = out["BridgeLambdaName"]

    def invoke(event: dict) -> dict:
        return _invoke(ctx, function, event)

    status = invoke({"action": "engine_status"})
    assert status["ok"] and status["result"]["status"] == "healthy", f"engine status {status!r}"
    started = invoke({"action": "start_loader", "iam_role_arn": out["LoaderRoleArn"],
                      "source": f"s3://{out['LoaderBucketName']}/graph/"})
    assert started["ok"] and started["http_status"] == 200, f"POST /loader returned {started!r}"
    load_id = json.loads(started["body"])["payload"]["loadId"]
    job = _poll_until(
        ctx, lambda: invoke({"action": "loader_status", "load_id": load_id}),
        lambda r: not r["ok"] or r["result"]["payload"]["overallStatus"]["status"] not in (
            "LOAD_NOT_STARTED", "LOAD_IN_QUEUE", "LOAD_IN_PROGRESS"),
        timeout_s=600.0, description=f"load {load_id} to finish")
    assert job["ok"] and job["result"]["payload"]["overallStatus"]["status"] == "LOAD_COMPLETED", (
        f"load {load_id!r} ended as {job!r}"
    )
    counts = (invoke({"action": "vertex_count"}), invoke({"action": "edge_count"}))
    assert [(c["ok"], c["count"]) for c in counts] == [(True, 5), (True, 6)], (
        f"the loaded graph counts {counts!r}, expected 5 vertices and 6 edges"
    )
    path = invoke({"action": "shortest_path", "from": "alice", "to": "eve"})
    assert path == {"ok": True, "path_length": 3}, f"alice to eve returned {path!r}"


def _invoke(ctx, function: str, event: dict) -> dict:
    """Invoke the bridge synchronously; asserts the function itself did not fail."""
    # A first invoke in a private VPC can outlast the SDK's default 60 s read timeout.
    lam = ctx.client("lambda", region=_REGION,
                     config=Config(read_timeout=330, retries={"max_attempts": 0}))
    result = lam.invoke(FunctionName=function, Payload=json.dumps(event).encode())
    body = result["Payload"].read()
    assert result["StatusCode"] == 200 and "FunctionError" not in result, (
        f"Invoke {function} {event!r} returned {result['StatusCode']!r} "
        f"FunctionError={result.get('FunctionError')!r}: {body[-600:]!r}"
    )
    return json.loads(body)


def _assert_owned_resources_gone(ctx, outputs) -> None:
    """A sample of what the stacks owned, each answering not-found after destroy."""
    probes = [
        ("profiles domain",
         lambda: ctx.client("customer-profiles", region=_REGION).get_domain(
             DomainName=outputs["Connect"]["ProfilesDomainName"]),
         ("ResourceNotFoundException",)),
        ("seed bucket",
         lambda: ctx.client("s3", region=_REGION).head_bucket(
             Bucket=outputs["S3Etl"]["ETLBucketName"]),
         ("404",)),
        ("thing",
         lambda: ctx.client("iot", region=_REGION).describe_thing(
             thingName=outputs["Iot"]["ThingName"]),
         ("ResourceNotFoundException",)),
        ("event bus",
         lambda: ctx.client("events", region=_REGION).describe_event_bus(
             Name=outputs["EventBridge"]["EventBusName"]),
         ("ResourceNotFoundException",)),
        ("stream",
         lambda: ctx.client("kinesis", region=_REGION).describe_stream_summary(
             StreamName=outputs["Kinesis"]["KinesisStreamName"]),
         ("ResourceNotFoundException",)),
        ("database instance",
         lambda: ctx.client("rds", region=_REGION).describe_db_instances(
             DBInstanceIdentifier=outputs["RdsDms"]["MySQLInstanceId"]),
         ("DBInstanceNotFound",)),
        ("kafka cluster",
         lambda: ctx.client("kafka", region=_REGION).describe_cluster_v2(
             ClusterArn=outputs["Msk"]["ClusterArn"]),
         ("NotFoundException",)),
        ("graph cluster",
         lambda: ctx.client("neptune", region=_REGION).describe_db_clusters(
             DBClusterIdentifier=outputs["Neptune"]["NeptuneClusterId"]),
         ("DBClusterNotFoundFault",)),
        ("bridge function",
         lambda: ctx.client("lambda", region=_REGION).get_function(
             FunctionName=outputs["Neptune"]["BridgeLambdaName"]),
         ("ResourceNotFoundException",)),
        ("delivery role",
         lambda: ctx.client("iam", region=_REGION).get_role(
             RoleName=outputs["Kinesis"]["FirehoseRoleName"]),
         ("NoSuchEntity",)),
    ]
    for label, probe, codes in probes:
        code, _ = _error(f"{label} probe", probe)
        assert code in codes, f"after destroy, the {label} answered {code!r}, expected {codes!r}"
    cluster = outputs["Ecs"]["ClusterName"]
    described = ctx.client("ecs", region=_REGION).describe_clusters(clusters=[cluster])
    statuses = [c["status"] for c in described["clusters"]]
    assert statuses in ([], ["INACTIVE"]), f"after destroy, ECS cluster {cluster!r} is {statuses!r}"


def _endpoint_zones(ctx, ec2) -> list[str]:
    """Standard zones, sorted, that host every interface endpoint service the estate uses."""
    zones = ec2.describe_availability_zones()["AvailabilityZones"]
    standard = {
        z["ZoneName"]
        for z in zones
        if z.get("State", "available") == "available"
        and z.get("ZoneType", "availability-zone") == "availability-zone"
        and z.get("OptInStatus", "opt-in-not-required") == "opt-in-not-required"
    }
    names = [f"com.amazonaws.{_REGION}.{s}" for s in _ENDPOINT_SERVICES]
    details = ec2.describe_vpc_endpoint_services(ServiceNames=names)["ServiceDetails"]
    found = {d["ServiceName"] for d in details}
    assert found == set(names), f"endpoint services {sorted(set(names) - found)!r} are missing"
    for detail in details:
        standard &= set(detail["AvailabilityZones"])
    return sorted(standard)


def _s3_prefix_list(ctx, ec2) -> str:
    """The id of the region's S3 managed prefix list."""
    lists = ec2.describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{_REGION}.s3"]}])["PrefixLists"]
    assert len(lists) == 1, f"the region's S3 prefix lists are {lists!r}"
    return str(lists[0]["PrefixListId"])


def _iot_settings(iot) -> dict[str, Any]:
    """The account's IoT logging and indexing settings, without response metadata."""
    def strip(response: dict) -> dict:
        return {k: v for k, v in response.items() if k != "ResponseMetadata"}

    try:
        v2: dict | None = strip(iot.get_v2_logging_options())
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotConfiguredException":
            raise
        v2 = None
    try:
        logging: dict | None = strip(iot.get_logging_options())
    except ClientError as exc:
        # An account that never set v1 logging options is refused with this exact message.
        error = exc.response["Error"]
        if (error["Code"], error.get("Message")) != (
                "InvalidRequestException", "No Logging Options found"):
            raise
        logging = None
    return {"v2_logging": v2, "logging": logging,
            "indexing": strip(iot.get_indexing_configuration())}


def _restore_iot_settings(ctx, state) -> None:
    """Put back any IoT logging or indexing setting that differs from the run's start."""
    iot = ctx.client("iot", region=_REGION)
    prior = state["prior_iot"]
    current = _iot_settings(iot)
    if current["v2_logging"] != prior["v2_logging"]:
        assert prior["v2_logging"] is not None, (
            f"IoT v2 logging was unconfigured and is now {current['v2_logging']!r}"
        )
        iot.set_v2_logging_options(**prior["v2_logging"])
    if current["logging"] != prior["logging"]:
        assert prior["logging"] is not None and prior["logging"].get("roleArn"), (
            f"IoT logging was {prior['logging']!r} and is now {current['logging']!r}"
        )
        iot.set_logging_options(loggingOptionsPayload=prior["logging"])
    if current["indexing"] != prior["indexing"]:
        iot.update_indexing_configuration(**{
            key: {k: v for k, v in value.items() if k != "managedFields"}
            for key, value in prior["indexing"].items()
        })
    after = _iot_settings(iot)
    assert after == prior, f"IoT settings are {after!r} after restoring {prior!r}"


def _delete_shadow(ctx, thing: str | None) -> None:
    """Delete the thing's classic shadow, which outlives the thing; absent is fine."""
    if not thing:
        return
    try:
        ctx.client("iot-data", region=_REGION).delete_thing_shadow(thingName=thing)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _empty_table_bucket(ctx, bucket_arn: str) -> None:
    """Delete every table, then every namespace, so the table bucket itself can be deleted."""
    s3t = ctx.client("s3tables", region=_REGION)
    try:
        for page in s3t.get_paginator("list_tables").paginate(tableBucketARN=bucket_arn):
            for t in page["tables"]:
                s3t.delete_table(tableBucketARN=bucket_arn, namespace=t["namespace"][0],
                                 name=t["name"])
        for page in s3t.get_paginator("list_namespaces").paginate(tableBucketARN=bucket_arn):
            for ns in page["namespaces"]:
                s3t.delete_namespace(tableBucketARN=bucket_arn, namespace=ns["namespace"][0])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _physical_ids(state, part: str, resource_type: str) -> list[str]:
    """The recorded physical ids of `resource_type` in the stack `part`."""
    return [pid for rtype, pid, _ in state["resources"].get(part, []) if rtype == resource_type]


def _record_resources(ctx, state) -> None:
    """Record every stack's (type, physical id, logical id), merged so a deleted stack keeps it.

    A stack is read by its id once known, which still lists a deleted stack's resources.
    """
    cfn = ctx.client("cloudformation", region=_REGION)
    ids = state.setdefault("stack_ids", {})
    for part, name in state["stacks"].items():
        try:
            if part not in ids:
                ids[part] = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
            found = [
                (r["ResourceType"], r["PhysicalResourceId"], r["LogicalResourceId"])
                for page in cfn.get_paginator("list_stack_resources").paginate(
                    StackName=ids[part])
                for r in page["StackResourceSummaries"]
                if r.get("PhysicalResourceId")
            ]
        except ClientError as exc:
            if _stack_missing(exc):
                continue
            raise
        known = state["resources"].setdefault(part, [])
        known.extend(pair for pair in found if pair not in known)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _raise_if_budget_spent(ctx, what: str) -> None:
    """A wait the run budget ended is not graded."""
    if _budget_spent(ctx):
        raise TimeoutError(f"the run budget ended while waiting for {what}; not graded")


def _poll_until(ctx, probe, predicate, *, timeout_s: float, description: str):
    """Poll probe() every 2 s until predicate(result) holds; return the final result."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = probe()
    while not predicate(last) and time.monotonic() < deadline:
        time.sleep(_POLL_S)
        last = probe()
    if not predicate(last):
        _raise_if_budget_spent(ctx, description)
    return last


def _error(label: str, fn) -> tuple[str, str]:
    """The AWS `(code, message)` a call raises; raises naming `label` if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return str(exc.response["Error"]["Code"]), str(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the {label} call succeeded but was expected to be refused")


def _stack_missing(exc: ClientError) -> bool:
    """True only for CloudFormation's own not-found refusal for a stack name."""
    error = exc.response["Error"]
    return error["Code"] == "ValidationError" and "does not exist" in str(error.get("Message", ""))


def _stage_app(ctx, name: str) -> Path:
    """Copy `deployments/<name>` into a temp dir so `cdk.out` never lands in the repo."""
    source = Path(__file__).parent / "deployments" / name
    assert source.is_dir(), (
        f"the CDK app this check references is missing from disk: {source} does not exist "
        f"(artifact defect, not a missing prerequisite)"
    )
    assert (source / "app.py").is_file() and (source / "cdk.json").is_file(), (
        f"the CDK app at {source} is incomplete: app.py present={(source / 'app.py').is_file()}, "
        f"cdk.json present={(source / 'cdk.json').is_file()}"
    )
    work = Path(tempfile.mkdtemp(prefix=f"sim2real-{name}-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    staged = work / name
    shutil.copytree(source, staged, ignore=shutil.ignore_patterns(
        "cdk.out", "out-*", ".venv", "__pycache__", "node_modules"))
    return staged


def _bootstrap(ctx, state) -> None:
    """`cdk bootstrap` for one per-run qualifier, in a scratch cwd of its own."""
    ctx.verify_account_safety()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-sio-boot-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    command = [
        "cdk", "bootstrap", f"aws://{state['account']}/{_REGION}",
        "--qualifier", state["qualifier"],
        "--toolkit-stack-name", state["toolkit"],
        "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
        # The staging bucket's name does not carry the sim2real prefix, so tag it via the stack.
        "--tags", f"sim2real={CHECK}",
        *_CDK_FLAGS,
    ]
    _run_cli(ctx, command, scratch, _BOOTSTRAP_TIMEOUT_S,
             f"`cdk bootstrap` for qualifier {state['qualifier']!r}")


def _cdk(ctx, work: Path, args: list[str], context: dict[str, str], *,
         timeout_s: float) -> None:
    """Run the CDK CLI in *work* with the app's context; asserts it exits 0."""
    ctx.verify_account_safety()
    cmd = ["cdk", *args, *_CDK_FLAGS, "--no-color"]
    for key, value in context.items():
        cmd += ["--context", f"{key}={value}"]
    _run_cli(ctx, cmd, work, timeout_s, f"`cdk {' '.join(args[:2])}`")


def _run_cli(ctx, cmd: list[str], cwd: Path, timeout_s: float, what: str) -> None:
    """Run `cmd` in `cwd` under the run budget; asserts it exits 0, quoting the output tail."""
    try:
        # The CLI's own default region follows the estate's, whatever the runner's region is.
        env = {**ctx.subprocess_env(), "AWS_REGION": _REGION, "AWS_DEFAULT_REGION": _REGION}
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                                timeout=_budget_s(ctx, timeout_s))
    except subprocess.TimeoutExpired:
        _raise_if_budget_spent(ctx, what)
        raise
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}, expected 0; output tail: "
        f"{(result.stdout + result.stderr)[-1500:]!r}"
    )


def _delete_stacks_and_wait(ctx, names: list[str], timeout_s: float, before_retry=None) -> None:
    """Delete every stack in *names* at once and poll all of them to gone.

    A stack that reaches DELETE_FAILED is deleted once more, after ``before_retry(name)``, once
    the others settle; raises naming every stack still not gone.
    """
    failed = _delete_and_settle(ctx, names, timeout_s)
    if failed and before_retry is not None:
        for name in failed:
            before_retry(name)
        failed = _delete_and_settle(ctx, failed, timeout_s)
    if failed:
        raise AssertionError(f"stacks {failed!r} were not deleted during teardown")


def _delete_and_settle(ctx, names: list[str], timeout_s: float) -> list[str]:
    """Delete *names* and wait until each is gone or DELETE_FAILED; the ones not gone."""
    cfn = ctx.client("cloudformation", region=_REGION)
    pending = []
    for name in names:
        try:
            cfn.delete_stack(StackName=name)
            pending.append(name)
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
    failed: list[str] = []
    deadline = time.monotonic() + timeout_s
    while pending and time.monotonic() <= deadline:
        for name in list(pending):
            try:
                status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
            except ClientError as exc:
                if not _stack_missing(exc):
                    raise
                status = "DELETE_COMPLETE"
            if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
                pending.remove(name)
                if status == "DELETE_FAILED":
                    failed.append(name)
        if pending:
            time.sleep(_POLL_S)
    return failed + pending


def _empty_and_delete_bucket(ctx, bucket: str, *, delete: bool = True) -> None:
    """Purge every version and delete marker, then (unless told not to) the bucket."""
    s3 = ctx.client("s3", region=_REGION)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        if delete:
            s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(_POLL_S)


def _delete_secret(ctx, arn: str) -> None:
    """Delete a secret the stack left scheduled for deletion, without a recovery window."""
    try:
        ctx.client("secretsmanager", region=_REGION).delete_secret(
            SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _bootstrap_remnants(ctx, state) -> list[str]:
    """What bootstrap left behind, by exact name. Never a prefix sweep across the account."""
    qualifier, account = state["qualifier"], state["account"]
    remaining: list[str] = []
    try:
        status = ctx.client("cloudformation", region=_REGION).describe_stacks(
            StackName=state["toolkit"])["Stacks"][0]["StackStatus"]
        if status != "DELETE_COMPLETE":
            remaining.append(f"toolkit stack {state['toolkit']} in {status}")
    except ClientError as exc:
        if not _stack_missing(exc):
            raise
    try:
        ctx.client("s3", region=_REGION).head_bucket(Bucket=state["staging"])
        remaining.append(f"staging bucket {state['staging']}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise
    try:
        ctx.client("ssm", region=_REGION).get_parameter(Name=f"/cdk-bootstrap/{qualifier}/version")
        remaining.append("bootstrap version parameter")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    repository = f"cdk-{qualifier}-container-assets-{account}-{_REGION}"
    try:
        ctx.client("ecr", region=_REGION).describe_repositories(repositoryNames=[repository])
        remaining.append(f"container assets repository {repository}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    iam = ctx.client("iam", region=_REGION)
    roles = [role["RoleName"] for page in iam.get_paginator("list_roles").paginate()
             for role in page["Roles"] if role["RoleName"].startswith(f"cdk-{qualifier}-")]
    if roles:
        remaining.append(f"bootstrap roles {roles!r}")
    return remaining


def _teardown(ctx, state) -> None:
    """Delete every app stack and what they leave behind, then bootstrap itself.

    Every step runs; each failure is collected and the teardown raises naming all of them.
    """
    errors: list[str] = []
    end = time.monotonic() + _TEARDOWN_S

    def left(reserve: float = 0.0) -> float:
        return max(1.0, end - reserve - time.monotonic())

    stacks = state["stacks"]
    parts = {name: part for part, name in stacks.items()}

    def empty_buckets(name: str) -> None:
        # A bucket refilled after its auto-delete handler ran fails the stack's delete.
        for bucket in _physical_ids(state, parts[name], "AWS::S3::Bucket"):
            _empty_and_delete_bucket(ctx, bucket, delete=False)

    def before_stacks() -> list[tuple[str, Any]]:
        # The cheap steps first, so a teardown cut short by its own deadline has done them: the
        # account-wide IoT settings, the shadow that outlives its thing, and the table bucket's
        # contents, without which its stack cannot delete it.
        thing = state["thing"] or next(iter(_physical_ids(state, "Iot", "AWS::IoT::Thing")), None)
        return [
            ("IoT logging and indexing settings", lambda: _restore_iot_settings(ctx, state)),
            (f"shadow of thing {thing}", lambda: _delete_shadow(ctx, thing)),
            *[(f"table bucket contents {arn}", lambda arn=arn: _empty_table_bucket(ctx, arn))
              for arn in _physical_ids(state, "RdsDms", "AWS::S3Tables::TableBucket")],
        ]

    names = list(stacks.values())
    app_stacks = f"app stacks {names}"

    def delete_stacks() -> list[tuple[str, Any]]:
        return [
            (app_stacks, lambda: _delete_stacks_and_wait(ctx, names, left(_AFTER_STACKS_S),
                                                         empty_buckets)),
            # A stack a timed-out deploy kept creating may hold resources the first inventory
            # missed.
            ("stack resource inventory after delete", lambda: _record_resources(ctx, state)),
        ]

    def residue() -> list[tuple[str, Any]]:
        logs = ctx.client("logs", region=_REGION)
        log_groups = [f"/aws/lambda/{fn}" for part in stacks
                      for fn in _physical_ids(state, part, "AWS::Lambda::Function")]
        log_groups += [name for part in stacks
                       for name in _physical_ids(state, part, "AWS::Logs::LogGroup")]
        return [
            *[(f"secret {arn}", lambda arn=arn: _delete_secret(ctx, arn))
              for part in stacks
              for arn in _physical_ids(state, part, "AWS::SecretsManager::Secret")],
            # Never below the time its three absent reads take, so a gone group is not residue.
            *[(f"log group {name}", lambda name=name: _reap_log_group(
                logs, name, budget_s=max(10.0, min(180.0, left(120.0)))))
              for name in log_groups],
        ]

    def bootstrap() -> list[tuple[str, Any]]:
        if any(e.startswith(app_stacks) for e in errors):
            # A leftover app stack still needs the toolkit's cfn-exec role to be deleted later.
            errors.append(f"staging bucket {state['staging']} and toolkit stack "
                          f"{state['toolkit']} kept: an app stack was not deleted")
            return []
        return [
            (f"staging bucket {state['staging']}",
             lambda: _empty_and_delete_bucket(ctx, state["staging"])),
            (f"toolkit stack {state['toolkit']}",
             lambda: _delete_stacks_and_wait(ctx, [state["toolkit"]], min(900.0, left()))),
            ("bootstrap remnants", lambda: _assert_no_bootstrap_remnants(ctx, state)),
        ]

    phases = (lambda: [("stack resource inventory", lambda: _record_resources(ctx, state))],
              before_stacks, delete_stacks, residue, bootstrap)
    for phase in phases:
        for label, fn in phase():
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 — collected and raised below, never swallowed
                errors.append(f"{label}: {exc!r}")
    if errors:
        raise AssertionError("teardown left residue: " + "; ".join(errors))


def _assert_no_bootstrap_remnants(ctx, state) -> None:
    """Raise naming whatever bootstrap left behind."""
    remaining = _bootstrap_remnants(ctx, state)
    assert not remaining, f"bootstrap remnants still present: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
