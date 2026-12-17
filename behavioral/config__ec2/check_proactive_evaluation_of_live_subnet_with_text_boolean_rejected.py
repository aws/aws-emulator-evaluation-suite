"""proactive-evaluation-of-live-subnet-with-text-boolean-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proactive-evaluation-of-live-subnet-with-text-boolean-rejected"
GROUP = "cross-service"
SERVICES = ["config", "ec2"]

_SCHEMA_MISMATCH = (
    "InvalidParameterValueException",
    "The provided resource configuration doesn't match the CloudFormation Schema for "
    "AWS::EC2::Subnet resource type.",
)
# A lowercase UUID followed by a hex suffix.
_EVALUATION_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}-[0-9a-f]{11}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the evaluation was accepted: {result!r}")


def _own_subnet(ctx, ec2):
    """A VPC and one subnet of this check, returned as EC2 describes the subnet."""
    tag = ctx.unique_name("sim2real-xsvc-evalsubnet-")
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": tag}]}]
    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    spec = [{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": tag}]}]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.42.1.0/24",
                               TagSpecifications=spec)["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    ec2.get_waiter("subnet_available").wait(SubnetIds=[subnet],
                                             WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    return ec2.describe_subnets(SubnetIds=[subnet])["Subnets"][0]


def _evaluations_in(cfg, context_id):
    pages = cfg.get_paginator("list_resource_evaluations").paginate(
        Filters={"EvaluationContextIdentifier": context_id})
    return [e["ResourceEvaluationId"] for p in pages for e in p["ResourceEvaluations"]]


def _until(fn, done, timeout_s=90.0):
    deadline = time.monotonic() + timeout_s
    while True:
        value = fn()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A live subnet's configuration, as EC2 describes it, starts a proactive evaluation; the same
    configuration with MapPublicIpOnLaunch as text fails the AWS::EC2::Subnet schema check.
    """
    ec2 = ctx.client("ec2")
    cfg = ctx.client("config")
    subnet = _own_subnet(ctx, ec2)
    assert subnet["MapPublicIpOnLaunch"] is False, (
        f"a new subnet maps public IPs by default: {subnet['MapPublicIpOnLaunch']!r}"
    )
    described = {"VpcId": subnet["VpcId"], "CidrBlock": subnet["CidrBlock"],
                 "AvailabilityZone": subnet["AvailabilityZone"],
                 "MapPublicIpOnLaunch": subnet["MapPublicIpOnLaunch"]}
    as_text = dict(described, MapPublicIpOnLaunch=json.dumps(subnet["MapPublicIpOnLaunch"]))
    good_context = ctx.unique_name("sim2real-xsvc-evalctx-good-")
    bad_context = ctx.unique_name("sim2real-xsvc-evalctx-bad-")

    def start(configuration, context_id):
        evaluation_id = cfg.start_resource_evaluation(
            EvaluationMode="PROACTIVE",
            EvaluationContext={"EvaluationContextIdentifier": context_id},
            ResourceDetails={
                "ResourceId": subnet["SubnetId"],
                "ResourceType": "AWS::EC2::Subnet",
                "ResourceConfiguration": json.dumps(configuration),
                "ResourceConfigurationSchemaType": "CFN_RESOURCE_SCHEMA",
            },
        )["ResourceEvaluationId"]
        assert _EVALUATION_ID.fullmatch(evaluation_id), (
            f"ResourceEvaluationId has an unexpected shape: {evaluation_id!r}"
        )
        return evaluation_id

    # Positive control: EC2's own description, with its boolean as a JSON boolean.
    good_id = start(described, good_context)
    summary = cfg.get_resource_evaluation_summary(ResourceEvaluationId=good_id)
    echoed = summary["ResourceDetails"]
    assert (echoed["ResourceId"], json.loads(echoed["ResourceConfiguration"])) == (
        subnet["SubnetId"], described
    ), f"the accepted evaluation echoes {echoed!r}"
    assert summary["EvaluationContext"] == {"EvaluationContextIdentifier": good_context}, (
        f"evaluation context {summary.get('EvaluationContext')!r}"
    )
    listed = _until(lambda: _evaluations_in(cfg, good_context), bool)
    assert listed == [good_id], f"the control context lists {listed!r}, expected one evaluation"

    # The one break: the boolean sent as the text EC2 would print for it.
    got = _refusal(lambda: start(as_text, bad_context))
    assert got == _SCHEMA_MISMATCH, f"expected {_SCHEMA_MISMATCH!r}, got {got!r}"
    refused = _evaluations_in(cfg, bad_context)
    assert refused == [], f"the refused evaluation was recorded: {refused!r}"

    # Restored to the boolean, the identical request in that context is accepted and listed.
    fixed_id = start(described, bad_context)
    listed = _until(lambda: _evaluations_in(cfg, bad_context), bool)
    assert listed == [fixed_id], f"the restored context lists {listed!r}, expected {fixed_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
