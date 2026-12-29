"""proactive-evaluation-of-raw-describe-subnets-output-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proactive-evaluation-of-raw-describe-subnets-output-rejected"
GROUP = "cross-service"
SERVICES = ["config", "ec2"]

_NOT_THE_SCHEMA = (
    "InvalidParameterValueException",
    "The provided resource configuration doesn't match the CloudFormation Schema for "
    "AWS::EC2::Subnet resource type.",
)
# DescribeSubnets fields the AWS::EC2::Subnet schema does not declare as properties.
_DESCRIBE_ONLY = ("State", "AvailableIpAddressCount", "DefaultForAz", "SubnetArn", "OwnerId")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the evaluation was started: {answer!r}")


def _contexts(cfg, context_id):
    pages = cfg.get_paginator("list_resource_evaluations").paginate(
        Filters={"EvaluationContextIdentifier": context_id})
    return [e["ResourceEvaluationId"] for page in pages for e in page["ResourceEvaluations"]]


def _listed_under(cfg, context_id, wanted, cap_s):
    """Re-list one evaluation context until it holds ``wanted``; the listing may trail the start."""
    deadline = time.monotonic() + cap_s
    while True:
        found = _contexts(cfg, context_id)
        if found == wanted or time.monotonic() > deadline:
            return found
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A live subnet's DescribeSubnets entry, with its describe-only fields, fails the
    AWS::EC2::Subnet schema check of a proactive evaluation; the schema's own properties pass.
    """
    ec2 = ctx.client("ec2")
    cfg = ctx.client("config")
    name = ctx.unique_name("sim2real-xsvc-rawsubnet-")
    tag = [{"Key": "sim2real", "Value": name}]
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an id shaped {vpc!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.8.0/24", TagSpecifications=[
        {"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned an id shaped {subnet_id!r}")
    described = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
    missing = [field for field in _DESCRIBE_ONLY if field not in described]
    assert not missing, f"DescribeSubnets omits {missing!r} for the new subnet"

    properties = {"VpcId": described["VpcId"], "CidrBlock": described["CidrBlock"],
                  "AvailabilityZone": described["AvailabilityZone"],
                  "MapPublicIpOnLaunch": described["MapPublicIpOnLaunch"]}
    raw = dict(properties, **{field: described[field] for field in _DESCRIBE_ONLY})

    def start(configuration, context_id):
        return cfg.start_resource_evaluation(
            EvaluationMode="PROACTIVE",
            EvaluationContext={"EvaluationContextIdentifier": context_id},
            ResourceDetails={"ResourceId": subnet_id, "ResourceType": "AWS::EC2::Subnet",
                             "ResourceConfiguration": json.dumps(configuration),
                             "ResourceConfigurationSchemaType": "CFN_RESOURCE_SCHEMA"},
        )["ResourceEvaluationId"]

    # Positive control: only the properties the schema declares.
    control = f"{name}-schema"
    accepted = start(properties, control)
    assert isinstance(accepted, str) and 1 <= len(accepted) <= 128, (
        f"the evaluation id is not a 1-128 character string: {accepted!r}")
    summary = cfg.get_resource_evaluation_summary(ResourceEvaluationId=accepted)
    echoed = json.loads(summary["ResourceDetails"]["ResourceConfiguration"])
    assert echoed == properties, f"the accepted evaluation holds {echoed!r}"

    listed = _listed_under(cfg, control, [accepted], 60.0)
    assert listed == [accepted], f"the accepted evaluation's context lists {len(listed)} ids"

    refused_context = f"{name}-raw"
    got = _refused(lambda: start(raw, refused_context))
    assert got == _NOT_THE_SCHEMA, f"expected {_NOT_THE_SCHEMA!r}, got {got!r}"

    # One describe-only field is enough: each alone beside the properties is refused too.
    for field in _DESCRIBE_ONLY:
        got = _refused(lambda f=field: start(dict(properties, **{f: described[f]}),
                                             refused_context))
        assert got == _NOT_THE_SCHEMA, f"{field} beside the properties answered {got!r}"

    recorded = _contexts(cfg, refused_context)
    assert recorded == [], f"the refused evaluations were recorded: {recorded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
