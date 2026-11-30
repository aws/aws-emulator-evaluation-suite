"""ec2mr-cfnres-lookalike-physical-id-rejected-by-owning-service."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-lookalike-physical-id-rejected-by-owning-service"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "sqs", "ssm"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The PhysicalResourceId is exact, not approximate: a one-character mutation of the queue URL is
    rejected by SQS as AWS.SimpleQueueService.NonExistentQueue, and the same mutation of the
    parameter name is rejected by SSM as ParameterNotFound, while the unmutated ids both resolve."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-behav-cfnres-near-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": "exactness"}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {}},
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    rows = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]}
    url, param = rows["Queue"], rows["Param"]

    # POSITIVE CONTROLS first: both real ids resolve, so the rejections below are about the mutation.
    assert sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"].endswith(
            url.rsplit("/", 1)[-1]), (
        f"the queue's ARN does not end in the name inside its own URL {url!r}"
    )
    assert ssm.get_parameter(Name=param)["Parameter"]["Value"] == "exactness", (
        f"the control parameter {param!r} did not round-trip its value"
    )

    # Break exactly ONE character, in the identifying segment only.
    near_url = _mutate_last_char(url)
    near_param = _mutate_last_char(param)
    assert near_url != url and near_param != param, "the mutation must change the id"
    assert len(near_url) == len(url) and len(near_param) == len(param), (
        "the mutation must not change the id's length, or the rejection could be about the form"
    )

    got = _error(lambda: sqs.get_queue_attributes(QueueUrl=near_url,
                                                 AttributeNames=["QueueArn"]))
    assert got == ("AWS.SimpleQueueService.NonExistentQueue",
                   "The specified queue does not exist."), (
        f"SQS answered {got!r} for the near-miss URL {near_url!r}; real AWS raises "
        f'("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")'
    )
    got2 = _error(lambda: ssm.get_parameter(Name=near_param))
    assert got2 == ("ParameterNotFound", ""), (
        f"SSM answered {got2!r} for the near-miss name {near_param!r}; real AWS raises "
        f'("ParameterNotFound", "")'
    )

    # And CloudFormation itself does not accept the near-miss as one of its own resources.
    got3 = _error(lambda: cfn.describe_stack_resources(PhysicalResourceId=near_url))
    assert got3 == ("ValidationError", f"Stack for {near_url} does not exist"), (
        f"the owning-stack lookup on the near-miss URL {near_url!r} answered {got3!r}; real AWS "
        f"raises ValidationError with 'Stack for {near_url} does not exist'"
    )

    # EFFECT ABSENT: the mutation created nothing, and the real resources are untouched.
    assert ssm.get_parameter(Name=param)["Parameter"]["Value"] == "exactness", (
        "the real parameter changed after the rejected lookups"
    )
    described = ssm.describe_parameters(
        Filters=[{"Key": "Name", "Values": [near_param]}])["Parameters"]
    assert described == [], (
        f"SSM lists {described!r} for the near-miss name — a rejected read must not create it"
    )
    assert {r["LogicalResourceId"]
            for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]} \
        == {"Param", "Queue"}, "the stack's resource set changed after the rejected lookups"


def _mutate_last_char(value: str) -> str:
    """Flip the final character to a different one from the same class, so the mutant stays a
    well-formed identifier and the rejection can only be about identity."""
    last = value[-1]
    swapped = "0" if last.isdigit() and last != "0" else "1" if last.isdigit() else (
        "z" if last != "z" else "y")
    return value[:-1] + swapped


def _error(fn) -> tuple[str, str]:
    """(code, message) that fn() raises; raises AssertionError on success."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    raise AssertionError(f"the call SUCCEEDED and returned {result!r}; real AWS rejects it")


def _await_terminal(cfn, stack: str, timeout_s: float = 240.0) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if "does not exist" in str(exc):
                return "GONE"
            raise
        if "IN_PROGRESS" not in last:
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack!r} never reached a terminal state within {timeout_s}s; "
                         f"last status was {last!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
