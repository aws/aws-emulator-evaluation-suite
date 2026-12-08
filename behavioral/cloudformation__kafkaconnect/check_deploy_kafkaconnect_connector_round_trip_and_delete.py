"""deploy-kafkaconnect-connector-round-trip-and-delete."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-kafkaconnect-connector-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "kafkaconnect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the templates, then run(). ----

_GONE = (
    "NotFoundException",
    "Invalid parameter connectorArn: The requested resource doesn’t exist.",
)
_IAM_PORT = 9098  # MSK's SASL/IAM listener


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _placeholder_plugin() -> bytes:
    """A plugin archive with no jars: the MirrorMaker connectors ship inside the Connect runtime."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("heartbeat-plugin/NOTICE.txt", "Uses the runtime's MirrorMaker 2 connectors.\n")
    return buf.getvalue()


def _infra_template(cluster_name, bucket, plugin_key, plugin_name):
    """A private VPC, an IAM-auth MSK Serverless cluster, the connector's role and its plugin."""
    def az(i):
        return {"Fn::Select": [i, {"Fn::GetAZs": ""}]}

    def subnet(i, cidr):
        return {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": cidr, "AvailabilityZone": az(i),
        }}

    scoped = [
        {"Fn::Sub": f"arn:${{AWS::Partition}}:kafka:${{AWS::Region}}:${{AWS::AccountId}}:"
                    f"{kind}/{cluster_name}/*"}
        for kind in ("cluster", "topic", "group")
    ]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # MSK refuses a VPC without DNS hostnames.
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.73.0.0/16", "EnableDnsSupport": True, "EnableDnsHostnames": True,
            }},
            "SubnetOne": subnet(0, "10.73.10.0/24"),
            "SubnetTwo": subnet(1, "10.73.20.0/24"),
            "BrokerAndWorkerGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real msk connect brokers and workers",
                "VpcId": {"Ref": "Vpc"},
            }},
            "IamListenerFromGroup": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                "GroupId": {"Ref": "BrokerAndWorkerGroup"},
                "SourceSecurityGroupId": {"Ref": "BrokerAndWorkerGroup"},
                "IpProtocol": "tcp", "FromPort": _IAM_PORT, "ToPort": _IAM_PORT,
            }},
            "Cluster": {"Type": "AWS::MSK::ServerlessCluster", "Properties": {
                "ClusterName": cluster_name,
                "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
                "VpcConfigs": [{
                    "SubnetIds": [{"Ref": "SubnetOne"}, {"Ref": "SubnetTwo"}],
                    "SecurityGroups": [{"Ref": "BrokerAndWorkerGroup"}],
                }],
            }},
            "WorkerRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "kafkaconnect.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
                "Policies": [{"PolicyName": "own-cluster-only", "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "kafka-cluster:*",
                                   "Resource": scoped}],
                }}],
            }},
            "Plugin": {"Type": "AWS::KafkaConnect::CustomPlugin", "Properties": {
                "Name": plugin_name,
                "ContentType": "ZIP",
                "Location": {"S3Location": {
                    "BucketArn": {"Fn::Sub": f"arn:${{AWS::Partition}}:s3:::{bucket}"},
                    "FileKey": plugin_key,
                }},
            }},
        },
        "Outputs": {
            "ClusterArn": {"Value": {"Ref": "Cluster"}},
            "SubnetOne": {"Value": {"Ref": "SubnetOne"}},
            "SubnetTwo": {"Value": {"Ref": "SubnetTwo"}},
            "GroupId": {"Value": {"Ref": "BrokerAndWorkerGroup"}},
            "RoleArn": {"Value": {"Fn::GetAtt": ["WorkerRole", "Arn"]}},
            "PluginArn": {"Value": {"Fn::GetAtt": ["Plugin", "CustomPluginArn"]}},
        },
    })


def _heartbeat_config(bootstrap):
    """MirrorMaker 2's heartbeat connector emitting into the same cluster over SASL/IAM."""
    config = {
        "connector.class": "org.apache.kafka.connect.mirror.MirrorHeartbeatConnector",
        "tasks.max": "1",
        "clusters": "upstream,local",
        "source.cluster.alias": "upstream",
        "target.cluster.alias": "local",
        "emit.heartbeats.interval.seconds": "30",
        "heartbeats.topic.replication.factor": "3",
        "key.converter": "org.apache.kafka.connect.converters.ByteArrayConverter",
        "value.converter": "org.apache.kafka.connect.converters.ByteArrayConverter",
    }
    for side in ("source", "target"):
        config.update({
            f"{side}.cluster.bootstrap.servers": bootstrap,
            f"{side}.cluster.security.protocol": "SASL_SSL",
            f"{side}.cluster.sasl.mechanism": "AWS_MSK_IAM",
            f"{side}.cluster.sasl.jaas.config":
                "software.amazon.msk.auth.iam.IAMLoginModule required;",
            f"{side}.cluster.sasl.client.callback.handler.class":
                "software.amazon.msk.auth.iam.IAMClientCallbackHandler",
        })
    return config


def _connector_template(name, description, infra, bootstrap):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Connector": {"Type": "AWS::KafkaConnect::Connector", "Properties": {
            "ConnectorName": name,
            "ConnectorDescription": description,
            "KafkaConnectVersion": "3.7.x",
            "Capacity": {"ProvisionedCapacity": {"McuCount": 1, "WorkerCount": 1}},
            "ConnectorConfiguration": _heartbeat_config(bootstrap),
            "KafkaCluster": {"ApacheKafkaCluster": {
                "BootstrapServers": bootstrap,
                "Vpc": {"Subnets": [infra["SubnetOne"], infra["SubnetTwo"]],
                        "SecurityGroups": [infra["GroupId"]]},
            }},
            "KafkaClusterClientAuthentication": {"AuthenticationType": "IAM"},
            "KafkaClusterEncryptionInTransit": {"EncryptionType": "TLS"},
            "Plugins": [{"CustomPlugin": {"CustomPluginArn": infra["PluginArn"], "Revision": 1}}],
            "ServiceExecutionRoleArn": infra["RoleArn"],
            "Tags": [{"Key": "sim2real-connector", "Value": name}],
        }}},
        "Outputs": {
            "ConnectorRef": {"Value": {"Ref": "Connector"}},
            "ConnectorArn": {"Value": {"Fn::GetAtt": ["Connector", "ConnectorArn"]}},
        },
    })


def _own_connector_arns(kc, name):
    listed = paginate(kc, "list_connectors", "connectors", connectorNamePrefix=name)
    return [c["connectorArn"] for c in listed if c["connectorName"] == name]


def _create_plugin_bucket(ctx, s3, bucket, key):
    if ctx.region == "us-east-1":  # the one Region that refuses an explicit LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_placeholder_plugin())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MSK Connect connector reaches RUNNING and reads back through kafkaconnect.

    Ref and GetAtt match the listed connector, every templated property and tag reads back, and
    the stack delete leaves DescribeConnector NotFound; liveness is graded by RUNNING alone.
    """
    cf = ctx.client("cloudformation")
    kc = ctx.client("kafkaconnect")
    kafka = ctx.client("kafka")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cfnkc-plugin-").lower()
    plugin_key = "heartbeat-plugin.zip"
    # The bucket's teardown is registered first, so it runs after both stacks are gone.
    _create_plugin_bucket(ctx, s3, bucket, plugin_key)

    cluster_name = ctx.unique_name("sim2real-cfnkc-msk-")
    infra_id = create_stack(
        ctx, cf, ctx.unique_name("sim2real-cfnkc-infra-"),
        _infra_template(cluster_name, bucket, plugin_key, ctx.unique_name("sim2real-cfnkc-pl-")),
        Capabilities=["CAPABILITY_IAM"],
    )
    status = wait_stack(cf, infra_id, timeout_s=1200)
    assert status == "CREATE_COMPLETE", (
        f"network, cluster and plugin stack ended {status!r}: "
        f"{decisive_rows(stack_events(cf, infra_id))!r}"
    )
    infra = stack_outputs(cf, infra_id)
    bootstrap = kafka.get_bootstrap_brokers(ClusterArn=infra["ClusterArn"])[
        "BootstrapBrokerStringSaslIam"
    ]

    stack = ctx.unique_name("sim2real-cfnkc-conn-")
    name = ctx.unique_name("sim2real-cfnkc-hb-")
    description = f"sim2real heartbeat connector {name}"
    conn_id = create_stack(ctx, cf, stack, _connector_template(name, description, infra, bootstrap))
    status = wait_stack(cf, conn_id, timeout_s=1800)
    assert status == "CREATE_COMPLETE", (
        f"connector stack ended {status!r}: {decisive_rows(stack_events(cf, conn_id))!r}"
    )
    out = stack_outputs(cf, conn_id)
    partition = conn_id.split(":")[1]
    arn_prefix = f"arn:{partition}:kafkaconnect:{ctx.region}:{ctx.account}:connector/{name}/"

    listed = until(lambda: _own_connector_arns(kc, name), bool)
    assert listed == [out["ConnectorRef"]], (
        f"ListConnectors found {len(listed)} connector(s) named {name!r}; Ref matches: "
        f"{out['ConnectorRef'] in listed!r}"
    )
    assert out["ConnectorArn"] == out["ConnectorRef"], "GetAtt ConnectorArn differs from Ref"
    assert out["ConnectorRef"].startswith(arn_prefix), (
        "connector ARN is not arn:<partition>:kafkaconnect:<region>:<account>:connector/<name>/<id>"
    )

    got = kc.describe_connector(connectorArn=listed[0])
    apache = got["kafkaCluster"]["apacheKafkaCluster"]
    seen = {
        "connectorArn": got["connectorArn"] == listed[0],
        "connectorName": got["connectorName"],
        "connectorDescription": got.get("connectorDescription"),
        "connectorState": got["connectorState"],
        "kafkaConnectVersion": got["kafkaConnectVersion"],
        "capacity": got["capacity"],
        "connectorConfiguration": got["connectorConfiguration"],
        "bootstrapServers": apache["bootstrapServers"] == bootstrap,
        "subnets": sorted(apache["vpc"]["subnets"]),
        "securityGroups": apache["vpc"]["securityGroups"],
        "authentication": got["kafkaClusterClientAuthentication"],
        "encryption": got["kafkaClusterEncryptionInTransit"],
        "plugins": [(p["customPlugin"]["customPluginArn"] == infra["PluginArn"],
                     p["customPlugin"]["revision"]) for p in got["plugins"]],
        "role": got["serviceExecutionRoleArn"] == infra["RoleArn"],
    }
    want = {
        "connectorArn": True,
        "connectorName": name,
        "connectorDescription": description,
        "connectorState": "RUNNING",
        "kafkaConnectVersion": "3.7.x",
        "capacity": {"provisionedCapacity": {"mcuCount": 1, "workerCount": 1}},
        "connectorConfiguration": _heartbeat_config(bootstrap),
        "bootstrapServers": True,
        "subnets": sorted([infra["SubnetOne"], infra["SubnetTwo"]]),
        "securityGroups": [infra["GroupId"]],
        "authentication": {"authenticationType": "IAM"},
        "encryption": {"encryptionType": "TLS"},
        "plugins": [(True, 1)],
        "role": True,
    }
    diff = {k: seen[k] for k in want if seen[k] != want[k]}
    assert not diff, f"DescribeConnector differs from the template in {diff!r}"

    tags_now = kc.list_tags_for_resource(resourceArn=listed[0])["tags"]
    own_tags = {k: v for k, v in tags_now.items() if not k.startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-connector": name}, (
        f"connector tags {own_tags!r}"
    )

    delete_stack(cf, conn_id)
    until_raises(lambda: kc.describe_connector(connectorArn=listed[0]), timeout_s=300)
    expect_error(lambda: kc.describe_connector(connectorArn=listed[0]), *_GONE)
    remaining = _own_connector_arns(kc, name)
    assert remaining == [], f"{len(remaining)} connector(s) still listed after the stack delete"

    delete_stack(cf, infra_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
