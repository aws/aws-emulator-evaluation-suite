"""ec2mr-cfnres-physical-ids-resolve-in-owning-services."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-physical-ids-resolve-in-owning-services"
GROUP = "state-machine"
SERVICES = ["cloudformation", "sqs", "ssm"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The PhysicalResourceId CloudFormation reports is the OWNING service's real handle: an SQS
    queue's is a queue URL GetQueueAttributes accepts, and an SSM parameter's is a name GetParameter
    accepts, each agreeing with the template's properties and surviving an in-place update unchanged.
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-behav-cfnres-own-")
    value = "sim2real-owning-service-round-trip"
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Param": {"Type": "AWS::SSM::Parameter",
                      "Properties": {"Type": "String", "Value": value}},
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"MessageRetentionPeriod": 3600}},
        },
    }
    created = cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template))
    ctx.on_cleanup(lambda: cfn.delete_stack(StackName=stack))
    status = _await_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack {stack!r} reached {status!r}, not CREATE_COMPLETE"

    account = created["StackId"].split(":")[4]
    rows = {r["LogicalResourceId"]: r for r in cfn.describe_stack_resources(
        StackName=stack)["StackResources"]}
    assert sorted(rows) == ["Param", "Queue"], f"the stack lists {sorted(rows)!r}"

    # --- the queue: its physical id is a URL, and it is a WORKING one -----------------------
    url = rows["Queue"]["PhysicalResourceId"]
    parsed = urlparse(url)  # parsed structurally, never split on '/': the form is not the contract
    # The host is environment: only its shape is asserted. The PATH is the contract.
    assert parsed.scheme in ("http", "https") and parsed.hostname, (
        f"the queue's PhysicalResourceId {url!r} is not an http(s) URL with a host"
    )
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn",
                                                                  "MessageRetentionPeriod"])["Attributes"]
    arn_parts = attrs["QueueArn"].split(":")
    assert arn_parts[:4] == ["arn", "aws", "sqs", ctx.region], (
        f"the queue's ARN is {attrs['QueueArn']!r}, which is not an SQS ARN in {ctx.region!r}"
    )
    assert arn_parts[4] == account, (
        f"the queue's ARN names account {arn_parts[4]!r} and the stack id names {account!r}"
    )
    # The property the TEMPLATE set survives into the owning service, so the physical id is not
    # merely well-formed: it points at the resource CloudFormation was asked to make.
    assert attrs["MessageRetentionPeriod"] == "3600", (
        f"the queue reports MessageRetentionPeriod {attrs['MessageRetentionPeriod']!r}; the template "
        f"set 3600, so either the physical id resolves elsewhere or the property was dropped"
    )
    # The queue NAME comes from the owning service's ARN, not from the URL under test; the URL's
    # path is /<account>/<name>, and the URL-less API resolves that name back to the same URL.
    name = arn_parts[5]
    assert parsed.path == f"/{account}/{name}", (
        f"the queue URL's path is {parsed.path!r}; expected /{account}/{name} from its ARN "
        f"{attrs['QueueArn']!r}"
    )
    resolved = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert resolved == url, (
        f"GetQueueUrl({name!r}) returned {resolved!r}, not the PhysicalResourceId {url!r}"
    )

    # --- the parameter: its physical id is the SSM name -------------------------------------
    param_name = rows["Param"]["PhysicalResourceId"]
    fetched = ssm.get_parameter(Name=param_name)["Parameter"]
    assert fetched["Name"] == param_name, (
        f"GetParameter echoed {fetched['Name']!r} for {param_name!r}"
    )
    assert fetched["Value"] == value, (
        f"the parameter holds {fetched['Value']!r}; the template set {value!r}"
    )
    assert fetched["ARN"].split(":")[4] == account, (
        f"the parameter's ARN {fetched['ARN']!r} names an account other than {account!r}"
    )
    # CloudFormation's generated name is not the logical id, and callers must not assume it is.
    assert param_name != "Param", (
        "the parameter's PhysicalResourceId equals its LogicalResourceId; real AWS generates a "
        "physical name, and an emulator that reuses the logical id lets a caller collide across stacks"
    )

    # --- an in-place update keeps the SAME physical ids, and resolves to the NEW property ---
    updated_value = "sim2real-owning-service-round-trip-updated"
    template["Resources"]["Param"]["Properties"]["Value"] = updated_value
    template["Resources"]["Queue"]["Properties"]["MessageRetentionPeriod"] = 7200
    cfn.update_stack(StackName=stack, TemplateBody=json.dumps(template))
    status2 = _await_terminal(cfn, stack)
    assert status2 == "UPDATE_COMPLETE", (
        f"stack {stack!r} update reached {status2!r}, not UPDATE_COMPLETE"
    )
    rows2 = {r["LogicalResourceId"]: r for r in cfn.describe_stack_resources(
        StackName=stack)["StackResources"]}
    assert rows2["Queue"]["PhysicalResourceId"] == url, (
        f"the queue's PhysicalResourceId moved from {url!r} to "
        f"{rows2['Queue']['PhysicalResourceId']!r}; changing MessageRetentionPeriod alone must not "
        f"replace it"
    )
    assert rows2["Param"]["PhysicalResourceId"] == param_name, (
        f"the parameter's PhysicalResourceId moved from {param_name!r} to "
        f"{rows2['Param']['PhysicalResourceId']!r}; changing Value alone must not replace it"
    )
    new_attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["MessageRetentionPeriod"])["Attributes"]
    assert new_attrs["MessageRetentionPeriod"] == "7200", (
        f"after the update, the queue's unchanged physical id {url!r} still resolves to "
        f"MessageRetentionPeriod {new_attrs['MessageRetentionPeriod']!r}; expected the new value 7200"
    )
    new_value = ssm.get_parameter(Name=param_name)["Parameter"]["Value"]
    assert new_value == updated_value, (
        f"after the update, the parameter's unchanged physical id {param_name!r} still resolves to "
        f"{new_value!r}; expected the new value {updated_value!r}"
    )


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
