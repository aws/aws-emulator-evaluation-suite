"""start-notebook-execution-rejects-missing-notebook-object."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-notebook-execution-rejects-missing-notebook-object"
GROUP = "notebook-execution"
SERVICES = ["emr"]

_RELEASE = "emr-7.9.0"
_NODE_TYPE = "m5.xlarge"
_EDITORS_POLICY = "AmazonElasticMapReduceEditorsRole"
_CLUSTER_POLICY = "AmazonElasticMapReduceRole"
_INSTANCE_POLICY = "AmazonElasticMapReduceforEC2Role"
_TAG = [{"Key": "sim2real", "Value": "notebook-refusal"}]
_NOTEBOOK = {
    "cells": [{"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [],
               "source": ["print(6 * 7)\n"]}],
    "metadata": {"kernelspec": {"name": "pysparkkernel", "display_name": "PySpark", "language": "python"}},
    "nbformat": 4,
    "nbformat_minor": 5,
}


_INLINE_DOCUMENTS = {
    "AmazonElasticMapReduceEditorsRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:AuthorizeSecurityGroupEgress",
                    "ec2:AuthorizeSecurityGroupIngress",
                    "ec2:CreateSecurityGroup",
                    "ec2:DescribeSecurityGroups",
                    "ec2:RevokeSecurityGroupEgress",
                    "ec2:CreateNetworkInterface",
                    "ec2:CreateNetworkInterfacePermission",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DeleteNetworkInterfacePermission",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:ModifyNetworkInterfaceAttribute",
                    "ec2:DescribeTags",
                    "ec2:DescribeInstances",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcs",
                    "elasticmapreduce:ListInstances",
                    "elasticmapreduce:DescribeCluster",
                    "elasticmapreduce:ListSteps"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "ec2:CreateTags",
                "Resource": "arn:aws:ec2:*:*:network-interface/*",
                "Condition": {
                    "ForAllValues:StringEquals": {
                        "aws:TagKeys": [
                            "aws:elasticmapreduce:editor-id",
                            "aws:elasticmapreduce:job-flow-id"
                        ]
                    }
                }
            }
        ]
    },
    "AmazonElasticMapReduceRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Resource": "*",
                "Action": [
                    "ec2:AuthorizeSecurityGroupEgress",
                    "ec2:AuthorizeSecurityGroupIngress",
                    "ec2:CancelSpotInstanceRequests",
                    "ec2:CreateFleet",
                    "ec2:CreateLaunchTemplate",
                    "ec2:CreateNetworkInterface",
                    "ec2:CreateSecurityGroup",
                    "ec2:CreateTags",
                    "ec2:DeleteLaunchTemplate",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DeleteSecurityGroup",
                    "ec2:DeleteTags",
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeAccountAttributes",
                    "ec2:DescribeDhcpOptions",
                    "ec2:DescribeImages",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstances",
                    "ec2:DescribeKeyPairs",
                    "ec2:DescribeLaunchTemplates",
                    "ec2:DescribeNetworkAcls",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribePrefixLists",
                    "ec2:DescribeRouteTables",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSpotInstanceRequests",
                    "ec2:DescribeSpotPriceHistory",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeTags",
                    "ec2:DescribeVpcAttribute",
                    "ec2:DescribeVpcEndpoints",
                    "ec2:DescribeVpcEndpointServices",
                    "ec2:DescribeVpcs",
                    "ec2:DetachNetworkInterface",
                    "ec2:ModifyImageAttribute",
                    "ec2:ModifyInstanceAttribute",
                    "ec2:RequestSpotInstances",
                    "ec2:RevokeSecurityGroupEgress",
                    "ec2:RunInstances",
                    "ec2:TerminateInstances",
                    "ec2:DeleteVolume",
                    "ec2:DescribeVolumeStatus",
                    "ec2:DescribeVolumes",
                    "ec2:DetachVolume",
                    "iam:GetRole",
                    "iam:GetRolePolicy",
                    "iam:ListInstanceProfiles",
                    "iam:ListRolePolicies",
                    "iam:PassRole",
                    "s3:CreateBucket",
                    "s3:Get*",
                    "s3:List*",
                    "sdb:BatchPutAttributes",
                    "sdb:Select",
                    "sqs:CreateQueue",
                    "sqs:Delete*",
                    "sqs:GetQueue*",
                    "sqs:PurgeQueue",
                    "sqs:ReceiveMessage",
                    "cloudwatch:PutMetricAlarm",
                    "cloudwatch:DescribeAlarms",
                    "cloudwatch:DeleteAlarms",
                    "application-autoscaling:RegisterScalableTarget",
                    "application-autoscaling:DeregisterScalableTarget",
                    "application-autoscaling:PutScalingPolicy",
                    "application-autoscaling:DeleteScalingPolicy",
                    "application-autoscaling:Describe*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "iam:CreateServiceLinkedRole",
                "Resource": "arn:aws:iam::*:role/aws-service-role/spot.amazonaws.com/AWSServiceRoleForEC2Spot*",
                "Condition": {
                    "StringLike": {
                        "iam:AWSServiceName": "spot.amazonaws.com"
                    }
                }
            }
        ]
    },
    "AmazonElasticMapReduceforEC2Role": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Resource": "*",
                "Action": [
                    "cloudwatch:*",
                    "dynamodb:*",
                    "ec2:Describe*",
                    "elasticmapreduce:Describe*",
                    "elasticmapreduce:ListBootstrapActions",
                    "elasticmapreduce:ListClusters",
                    "elasticmapreduce:ListInstanceGroups",
                    "elasticmapreduce:ListInstances",
                    "elasticmapreduce:ListSteps",
                    "kinesis:CreateStream",
                    "kinesis:DeleteStream",
                    "kinesis:DescribeStream",
                    "kinesis:GetRecords",
                    "kinesis:GetShardIterator",
                    "kinesis:MergeShards",
                    "kinesis:PutRecord",
                    "kinesis:SplitShard",
                    "rds:Describe*",
                    "s3:*",
                    "sdb:*",
                    "sns:*",
                    "sqs:*",
                    "glue:CreateDatabase",
                    "glue:UpdateDatabase",
                    "glue:DeleteDatabase",
                    "glue:GetDatabase",
                    "glue:GetDatabases",
                    "glue:CreateTable",
                    "glue:UpdateTable",
                    "glue:DeleteTable",
                    "glue:GetTable",
                    "glue:GetTables",
                    "glue:GetTableVersions",
                    "glue:CreatePartition",
                    "glue:BatchCreatePartition",
                    "glue:UpdatePartition",
                    "glue:DeletePartition",
                    "glue:BatchDeletePartition",
                    "glue:GetPartition",
                    "glue:GetPartitions",
                    "glue:BatchGetPartition",
                    "glue:CreateUserDefinedFunction",
                    "glue:UpdateUserDefinedFunction",
                    "glue:DeleteUserDefinedFunction",
                    "glue:GetUserDefinedFunction",
                    "glue:GetUserDefinedFunctions"
                ]
            }
        ]
    }
}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _wait(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    seen, pause = None, 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(20.0, pause * 2)


def _role(ctx, iam, prefix: str, service: str, managed: list[str]) -> str:
    name = ctx.unique_name(prefix)[:64]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in managed:
        iam.put_role_policy(RoleName=name, PolicyName=policy,
                            PolicyDocument=_inline_document(ctx, policy))
        ctx.on_cleanup(_ignore_missing(
            lambda p=policy: iam.delete_role_policy(RoleName=name, PolicyName=p), "NoSuchEntity"))
    return arn


def _network(ctx, ec2) -> str:
    """A VPC whose one subnet reaches only S3, through a gateway endpoint; returns the subnet."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offered = sorted(zones & {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}])["InstanceTypeOfferings"]})
    assert offered, f"no available zone offers {_NODE_TYPE}; zones were {sorted(zones)!r}"
    spec = [{"Key": "sim2real", "Value": "notebook-refusal"}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": spec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ec2, vpc))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.8.0/24", AvailabilityZone=offered[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": spec}])["Subnet"]["SubnetId"]
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway", RouteTableIds=[main_table],
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": spec}])
    return subnet


def _drop_vpc(ec2, vpc: str) -> None:
    """Delete the VPC once nothing holds it: endpoints, interfaces, the groups EMR added, the subnet."""
    scope = [{"Name": "vpc-id", "Values": [vpc]}]
    busy = {"DependencyViolation", "InvalidNetworkInterface.InUse"}
    for attempt in range(10):
        try:
            endpoints = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=scope)["VpcEndpoints"]
                         if e["State"].lower() not in ("deleted", "deleting")]
            if endpoints:
                ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints)
            for eni in ec2.describe_network_interfaces(Filters=scope)["NetworkInterfaces"]:
                if eni["Status"] == "available":
                    ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
            groups = [g for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
                      if g["GroupName"] != "default"]
            for g in groups:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"], IpPermissions=g["IpPermissions"])
                if g["IpPermissionsEgress"]:
                    ec2.revoke_security_group_egress(GroupId=g["GroupId"], IpPermissions=g["IpPermissionsEgress"])
            for g in groups:
                ec2.delete_security_group(GroupId=g["GroupId"])
            for s in ec2.describe_subnets(Filters=scope)["Subnets"]:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in busy or attempt == 9:
                raise
        time.sleep(min(60, 5 * 2 ** attempt))


def _terminate(emr, cluster: str) -> None:
    """Terminate the cluster and wait until it is gone, so nothing it uses is deleted under it."""
    emr.terminate_job_flows(JobFlowIds=[cluster])
    _wait(lambda: emr.describe_cluster(ClusterId=cluster)["Cluster"]["Status"]["State"],
          lambda s: s in ("TERMINATED", "TERMINATED_WITH_ERRORS"), budget_s=600, what=f"cluster {cluster} gone")


def _stop(emr, execution: str) -> None:
    """Stop an execution and wait for a terminal status."""
    status = emr.describe_notebook_execution(NotebookExecutionId=execution)["NotebookExecution"]["Status"]
    if status not in ("FINISHED", "FAILED", "STOPPED"):
        emr.stop_notebook_execution(NotebookExecutionId=execution)
    _wait(lambda: emr.describe_notebook_execution(NotebookExecutionId=execution)["NotebookExecution"]["Status"],
          lambda s: s in ("FINISHED", "FAILED", "STOPPED"), budget_s=300, what=f"execution {execution} end")


def _empty_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}).get("Errors")
        assert not errors, f"objects left in the bucket: {errors!r}"
    s3.delete_bucket(Bucket=bucket)


def _names(emr, cluster: str) -> set[str]:
    """Names of every notebook execution on ``cluster``, across pages."""
    names, marker = set(), None
    while True:
        page = emr.list_notebook_executions(ExecutionEngineId=cluster, **({"Marker": marker} if marker else {}))
        names |= {e.get("NotebookExecutionName", "") for e in page.get("NotebookExecutions", [])}
        marker = page.get("Marker")
        if not marker:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartNotebookExecution refuses an S3 notebook key that holds no object, starts nothing,
    and accepts the identical request once the object exists.
    """
    emr, iam, ec2, s3 = ctx.client("emr"), ctx.client("iam"), ctx.client("ec2"), ctx.client("s3")
    subnet = _network(ctx, ec2)

    cluster_role = _role(ctx, iam, "sim2real-nbref-svc-", "elasticmapreduce.amazonaws.com", [_CLUSTER_POLICY])
    node_role = _role(ctx, iam, "sim2real-nbref-node-", "ec2.amazonaws.com", [_INSTANCE_POLICY])
    node_name = node_role.rsplit("/", 1)[1]
    iam.create_instance_profile(InstanceProfileName=node_name, Tags=_TAG)
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_instance_profile(InstanceProfileName=node_name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node_name, RoleName=node_name)
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=node_name, RoleName=node_name),
        "NoSuchEntity"))
    reader_role = _role(ctx, iam, "sim2real-nbref-read-", "elasticmapreduce.amazonaws.com", [_EDITORS_POLICY])

    bucket = ctx.unique_name("sim2real-nbref-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_ignore_missing(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    reader_name = reader_role.rsplit("/", 1)[1]
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": [
        f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=reader_name, PolicyName="notebook-bucket", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=reader_name, PolicyName="notebook-bucket"), "NoSuchEntity"))
    key = "in/answer.ipynb"
    s3.put_object(Bucket=bucket, Key=key, Body=json.dumps(_NOTEBOOK).encode())

    cluster = None
    for attempt in range(8):
        try:
            cluster = emr.run_job_flow(
                Name=ctx.unique_name("sim2real-nbref-"), ReleaseLabel=_RELEASE,
                Applications=[{"Name": n} for n in ("Hadoop", "Spark", "Livy", "JupyterEnterpriseGateway")],
                ServiceRole=cluster_role, JobFlowRole=node_name, VisibleToAllUsers=True, Tags=_TAG,
                Instances={"InstanceGroups": [{"InstanceRole": "MASTER", "InstanceType": _NODE_TYPE,
                                               "InstanceCount": 1}],
                           "Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True,
                           "TerminationProtected": False})["JobFlowId"]
            break
        except ClientError as exc:
            # A just-created instance profile is not yet visible to EMR.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(5 * (attempt + 1))
    ctx.on_cleanup(lambda c=cluster: _terminate(emr, c))
    assert re.fullmatch(r"j-[A-Z0-9]+", cluster), f"cluster id has shape {len(cluster)} chars, prefix {cluster[:2]!r}"
    state = _wait(lambda: emr.describe_cluster(ClusterId=cluster)["Cluster"]["Status"],
                  lambda s: s["State"] in ("WAITING", "TERMINATING", "TERMINATED", "TERMINATED_WITH_ERRORS"),
                  budget_s=min(1200, _wait_budget(ctx, 400)), what="cluster WAITING")
    assert state["State"] == "WAITING", f"cluster ended {state!r}"

    def start(notebook_key: str, name: str) -> str:
        """Start the notebook at ``notebook_key``; whatever starts is stopped at cleanup."""
        execution = emr.start_notebook_execution(
            ExecutionEngine={"Id": cluster, "Type": "EMR"}, ServiceRole=reader_role,
            NotebookS3Location={"Bucket": bucket, "Key": notebook_key},
            OutputNotebookS3Location={"Bucket": bucket, "Key": "out/"},
            OutputNotebookFormat="HTML", NotebookExecutionName=name, Tags=_TAG)["NotebookExecutionId"]
        ctx.on_cleanup(lambda e=execution: _stop(emr, e))
        assert re.fullmatch(r"ex-[A-Z0-9]+", execution), (
            f"execution id has shape {len(execution)} chars, prefix {execution[:3]!r}")
        return execution

    control_name = ctx.unique_name("sim2real-nbref-ctl-")
    control = start(key, control_name)
    _wait(lambda: _names(emr, cluster), lambda names: control_name in names,
          budget_s=120, what="the control execution listed on the cluster")

    later_key = "in/later.ipynb"
    refused_name = ctx.unique_name("sim2real-nbref-gap-")
    try:
        accepted = start(later_key, refused_name)
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(f"a notebook key with no object was accepted as execution {accepted!r}")
    assert error["Code"] == "InvalidRequestException", f"missing notebook refused with {error!r}"
    # The sentence names the bucket, then the missing key; a parenthesised suffix may follow it.
    sentence = error.get("Message", "").partition(" (")[0]
    missing = f"/{later_key} does not exist in S3."
    assert sentence.startswith("sim2real-nbref-") and sentence.endswith(missing), (
        f"missing notebook message was {error.get('Message')!r}, expected the bucket then {missing!r}")

    names = _names(emr, cluster)
    assert control_name in names and refused_name not in names, (
        f"executions on the cluster after the refusal: control listed {control_name in names}, "
        f"refused listed {refused_name in names}")

    s3.put_object(Bucket=bucket, Key=later_key, Body=json.dumps(_NOTEBOOK).encode())
    restored = start(later_key, refused_name)
    described = emr.describe_notebook_execution(NotebookExecutionId=restored)["NotebookExecution"]
    assert described["NotebookExecutionName"] == refused_name, (
        f"restored execution is named {described['NotebookExecutionName']!r}")
    assert described["NotebookS3Location"] == {"Bucket": bucket, "Key": later_key}, (
        f"restored execution reads {described['NotebookS3Location']!r}")
    assert described["ExecutionEngine"]["Id"] == cluster, "restored execution runs on another cluster"
    assert restored != control, "the restored request reused the control's execution id"
    _wait(lambda: _names(emr, cluster), lambda listed: refused_name in listed,
          budget_s=120, what="the restored execution listed on the cluster")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
