"""batch-get-data-quality-result-v2-over-100-ids-rejected."""
from __future__ import annotations

import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-data-quality-result-v2-over-100-ids-rejected"
GROUP = "data-quality"
SERVICES = ["emr", "glue"]

RELEASE = "emr-spark-8.1.0"
NODE_TYPE = "m5.xlarge"
VPC_CIDR = "10.61.0.0/16"
SUBNET_CIDR = "10.61.8.0/24"
RULESET = 'Rules = [ RowCount = 3, IsComplete "name", IsUnique "id" ]'
_RESULT_ID = re.compile(r"^dqresult-[0-9a-f]{40}$")

# Evaluates one ruleset over one frame under one EvaluationContext and writes the in-process
# outcomes to S3.
SCRIPT = '''
import json, sys
from pyspark.sql import SparkSession
from awsdataquality.transforms import EvaluateDataQuality

bucket, prefix, ruleset, context = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
spark = SparkSession.builder.appName("dq-one-context").getOrCreate()
frame = spark.createDataFrame([(1, "ash"), (2, "birch"), (2, "cedar")], ["id", "name"])
out = EvaluateDataQuality.apply(
    frame=frame, ruleset=ruleset,
    publishing_options={"dataQualityEvaluationContext": context,
                        "enableDataQualityResultsPublishing": "true"})
seen = sorted([r["Rule"], r["Outcome"]] for r in out.collect())
spark.sparkContext.parallelize([json.dumps(seen)], 1).saveAsTextFile(
    "s3://%s/%s" % (bucket, prefix))
spark.stop()
'''

_EC2_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_EMR_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
    "Action": "sts:AssumeRole"}]}
_NET_RETRY = {"DependencyViolation", "InvalidNetworkInterfaceID.NotFound", "InvalidGroup.NotFound",
              "InvalidPermission.NotFound"}


def _ignore(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes count as already deleted."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _wait(read, done, *, budget_s, what):
    """Poll read() every 2 s until done(value); raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget(ctx, cap_s, reserve_s):
    """At most cap_s, leaving reserve_s of the check's remaining time for what follows."""
    left = ctx.time_left()
    return cap_s if left is None else max(60.0, min(cap_s, left - reserve_s))


def _bucket(ctx, s3, label):
    name = ctx.unique_name()
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_drop():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                      for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(lambda: _ignore(_empty_and_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": label})
    return name


def _roles(ctx, iam, bucket, label):
    """An EMR service role and an instance profile, each with only an inline policy."""
    node = ctx.unique_name()
    service = ctx.unique_name()
    node_arn = iam.create_role(RoleName=node, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore(lambda: iam.delete_role(RoleName=node), "NoSuchEntity"))
    iam.put_role_policy(RoleName=node, PolicyName="node", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Resource": "*", "Action": [
                "glue:PublishDataQuality", "glue:AccessDataQualityRuntimeConfiguration",
                "elasticmapreduce:Describe*", "elasticmapreduce:List*", "ec2:Describe*",
                "cloudwatch:PutMetricData"]}]}))
    ctx.on_cleanup(lambda: _ignore(
        lambda: iam.delete_role_policy(RoleName=node, PolicyName="node"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=node, Tags=label)
    ctx.on_cleanup(lambda: _ignore(
        lambda: iam.delete_instance_profile(InstanceProfileName=node), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=node, RoleName=node)
    ctx.on_cleanup(lambda: _ignore(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=node, RoleName=node), "NoSuchEntity"))

    iam.create_role(RoleName=service, AssumeRolePolicyDocument=json.dumps(_EMR_TRUST), Tags=label)
    ctx.on_cleanup(lambda: _ignore(lambda: iam.delete_role(RoleName=service), "NoSuchEntity"))
    iam.put_role_policy(RoleName=service, PolicyName="service", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Resource": "*", "Action": [
                "ec2:Describe*", "ec2:CreateNetworkInterface", "ec2:DeleteNetworkInterface",
                "ec2:DetachNetworkInterface", "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
                "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
                "ec2:RevokeSecurityGroupEgress", "ec2:RunInstances", "ec2:TerminateInstances",
                "ec2:CreateTags", "ec2:DeleteTags", "ec2:CreateFleet", "ec2:CreateLaunchTemplate",
                "ec2:DeleteLaunchTemplate", "ec2:ModifyInstanceAttribute", "ec2:DeleteVolume",
                "ec2:DetachVolume", "ec2:CreateVpcEndpoint", "ec2:ModifyVpcEndpoint",
                "ec2:DeleteVpcEndpoints", "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
                "iam:ListInstanceProfiles"]},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_arn}]}))
    ctx.on_cleanup(lambda: _ignore(
        lambda: iam.delete_role_policy(RoleName=service, PolicyName="service"), "NoSuchEntity"))
    _wait(lambda: iam.get_instance_profile(InstanceProfileName=node)["InstanceProfile"]["Roles"],
          bool, budget_s=60, what="instance profile role")
    return service, node


def _clear_vpc(ec2, emr, vpc, clusters, budget_s=900):
    """Wait for the clusters to terminate, then delete the VPC's endpoints, groups, subnet and itself."""
    deadline = time.monotonic() + budget_s
    scope = [{"Name": "vpc-id", "Values": [vpc]}]
    while True:
        try:
            for cid in clusters:
                state = emr.describe_cluster(ClusterId=cid)["Cluster"]["Status"]["State"]
                if not state.startswith("TERMINATED"):
                    raise RuntimeError(f"cluster still {state}")
            ends = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=scope)["VpcEndpoints"]
                    if e["State"].lower() not in ("deleted", "deleting")]
            if ends:
                ec2.delete_vpc_endpoints(VpcEndpointIds=ends)
            if ec2.describe_vpc_endpoints(Filters=scope + [
                    {"Name": "vpc-endpoint-state", "Values": ["deleting", "available", "pending"]}]
                    )["VpcEndpoints"]:
                raise RuntimeError("endpoints still deleting")
            for ni in ec2.describe_network_interfaces(Filters=scope)["NetworkInterfaces"]:
                if ni["Status"] != "available":
                    raise RuntimeError(f"interface {ni['Status']}")
                ec2.delete_network_interface(NetworkInterfaceId=ni["NetworkInterfaceId"])
            groups = [g for g in ec2.describe_security_groups(Filters=scope)["SecurityGroups"]
                      if g["GroupName"] != "default"]
            for g in groups:
                if g["IpPermissions"]:
                    ec2.revoke_security_group_ingress(GroupId=g["GroupId"],
                                                      IpPermissions=g["IpPermissions"])
            for g in groups:
                ec2.delete_security_group(GroupId=g["GroupId"])
            for sn in ec2.describe_subnets(Filters=scope)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in _NET_RETRY or time.monotonic() > deadline:
                raise
        except RuntimeError:
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _private_subnet(ctx, ec2, emr, clusters, label):
    """A subnet with no internet route, reaching S3 by a gateway and Glue by an interface endpoint."""
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    offered = sorted(o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [NODE_TYPE]}])["InstanceTypeOfferings"]
        if o["Location"] in zones)
    assert offered, f"no available zone offers {NODE_TYPE}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": label}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock=VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _clear_vpc(ec2, emr, vpc, clusters))
    _wait(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          budget_s=60, what="vpc")
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=SUBNET_CIDR, AvailabilityZone=offered[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    main = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["RouteTables"]
    ec2.create_vpc_endpoint(VpcId=vpc, VpcEndpointType="Gateway",
                            ServiceName=f"com.amazonaws.{ctx.region}.s3",
                            RouteTableIds=[t["RouteTableId"] for t in main],
                            TagSpecifications=spec("vpc-endpoint"))
    sg = ec2.create_security_group(GroupName=ctx.unique_name(), VpcId=vpc,
                                   Description="HTTPS to the Glue endpoint",
                                   TagSpecifications=spec("security-group"))["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": VPC_CIDR}]}])
    glue_ep = ec2.create_vpc_endpoint(
        VpcId=vpc, VpcEndpointType="Interface", ServiceName=f"com.amazonaws.{ctx.region}.glue",
        SubnetIds=[subnet], SecurityGroupIds=[sg], PrivateDnsEnabled=True,
        TagSpecifications=spec("vpc-endpoint"))["VpcEndpoint"]["VpcEndpointId"]
    _wait(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[glue_ep])["VpcEndpoints"][0]["State"],
          lambda s: s.lower() == "available", budget_s=300, what="glue endpoint")
    return subnet


def _cluster(ctx, emr, subnet, service, node, clusters, label):
    """A single-node Spark cluster that stays up for steps; its termination is registered at once."""
    cid = None
    for attempt in range(6):
        try:
            cid = emr.run_job_flow(
                Name=ctx.unique_name(), ReleaseLabel=RELEASE,
                Applications=[{"Name": "Spark"}], ServiceRole=service, JobFlowRole=node,
                Instances={"InstanceGroups": [{"InstanceRole": "MASTER", "InstanceType": NODE_TYPE,
                                               "InstanceCount": 1, "Market": "ON_DEMAND"}],
                           "Ec2SubnetId": subnet, "KeepJobFlowAliveWhenNoSteps": True},
                VisibleToAllUsers=True, Tags=label)["JobFlowId"]
            break
        except ClientError as exc:
            # A just-created role or profile may not be visible to EMR yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    clusters.append(cid)
    ctx.on_cleanup(lambda: _ignore(lambda: emr.terminate_job_flows(JobFlowIds=[cid]),
                                   "InvalidRequestException"))
    state = _wait(lambda: emr.describe_cluster(ClusterId=cid)["Cluster"]["Status"]["State"],
                  lambda s: s in ("WAITING", "TERMINATED", "TERMINATED_WITH_ERRORS"),
                  budget_s=_budget(ctx, 1200, 400), what="cluster start")
    assert state == "WAITING", (
        f"cluster ended {state!r}: {emr.describe_cluster(ClusterId=cid)['Cluster']['Status']!r}")
    return cid


def _run_step(ctx, emr, cid, name, args):
    """Submit one spark-submit step and wait for its terminal state."""
    sid = emr.add_job_flow_steps(JobFlowId=cid, Steps=[{
        "Name": name, "ActionOnFailure": "CONTINUE",
        "HadoopJarStep": {"Jar": "command-runner.jar",
                          "Args": ["spark-submit", "--deploy-mode", "client", *args]}}])["StepIds"][0]
    status = _wait(lambda: emr.describe_step(ClusterId=cid, StepId=sid)["Step"]["Status"],
                   lambda s: s["State"] in ("COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED"),
                   budget_s=_budget(ctx, 900, 300), what=f"step {name}")
    assert status["State"] == "COMPLETED", f"step {name} ended {status!r}"


def _error(call):
    """(code, message) of the refusal call() raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _results_for(glue, context):
    pages = glue.get_paginator("list_data_quality_results_v2").paginate(
        Filter={"EvaluationContext": context})
    return sorted(r["ResultId"] for page in pages for r in page["Results"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetDataQualityResultV2 reads an EMR-published result among 100 ids, reporting the other
    99 as not found, and refuses 101 ids with InvalidInputException.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_BatchGetDataQualityResultV2.html
    """
    s3, iam, ec2 = ctx.client("s3"), ctx.client("iam"), ctx.client("ec2")
    emr, glue = ctx.client("emr"), ctx.client("glue")
    clusters: list[str] = []
    label = [{"Key": "Name", "Value": ctx.unique_name()}]
    bucket = _bucket(ctx, s3, label)
    service, node = _roles(ctx, iam, bucket, label)
    subnet = _private_subnet(ctx, ec2, emr, clusters, label)
    s3.put_object(Bucket=bucket, Key="dq.py", Body=SCRIPT.encode())
    context = ctx.unique_name("dqbatch-")

    cid = _cluster(ctx, emr, subnet, service, node, clusters, label)
    _run_step(ctx, emr, cid, "dq-publish",
              [f"s3://{bucket}/dq.py", bucket, "out", RULESET, context])
    emr.terminate_job_flows(JobFlowIds=[cid])
    published = _wait(lambda: _results_for(glue, context), bool, budget_s=180,
                      what=f"published results under {context}")
    assert len(published) == 1, f"expected one published result, got {len(published)}"
    real = published[0]
    assert _RESULT_ID.match(real), f"published ResultId is not dqresult-<40 hex> ({len(real)} chars)"
    # Ids in the published id's format that no run published, derived from this check's own context.
    absent = ["dqresult-" + hashlib.sha1(f"{context}/{i}".encode()).hexdigest() for i in range(100)]
    assert all(_RESULT_ID.match(a) for a in absent), "an unpublished id is not in the published format"

    at_limit = glue.batch_get_data_quality_result_v2(ResultIds=[real] + absent[:99])
    assert [r["ResultId"] for r in at_limit["Results"]] == [real], (
        f"100 ids returned {len(at_limit['Results'])} result(s)")
    assert at_limit["Results"][0]["EvaluationContext"] == context, "result read under wrong context"
    assert sorted(at_limit["ResultsNotFound"]) == sorted(absent[:99]), (
        f"expected the 99 unpublished ids not found, got {len(at_limit['ResultsNotFound'])}")

    got = _error(lambda: glue.batch_get_data_quality_result_v2(ResultIds=[real] + absent))
    assert got == ("InvalidInputException", ""), f"101 ids answered {got!r}"

    again = glue.batch_get_data_quality_result_v2(ResultIds=[real] + absent[:99])
    assert [r["ResultId"] for r in again["Results"]] == [real], "the 100-id read no longer finds it"

    _wait(lambda: emr.describe_cluster(ClusterId=cid)["Cluster"]["Status"]["State"],
          lambda s: s.startswith("TERMINATED"), budget_s=_budget(ctx, 600, 60),
          what="cluster termination")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
