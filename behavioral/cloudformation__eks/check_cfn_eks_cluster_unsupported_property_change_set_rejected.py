"""cfn-eks-cluster-unsupported-property-change-set-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-eks-cluster-unsupported-property-change-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "eks"]

_LOGICAL = "Control"
_EXTRA = "ReplicaCount"


def _template(ctx, subnets: list[str], name: str, extra: bool) -> str:
    props = {
        "Name": name,
        "RoleArn": f"arn:{_partition(ctx)}:iam::{ctx.account}:role/{ctx.unique_name('sim2real-unused-')}",
        "ResourcesVpcConfig": {"SubnetIds": subnets},
    }
    if extra:
        props[_EXTRA] = 3
    return json.dumps({"Resources": {_LOGICAL: {"Type": "AWS::EKS::Cluster", "Properties": props}}})


def _partition(ctx) -> str:
    arn = ctx.client("sts").get_caller_identity()["Arn"]
    return arn.split(":", 2)[1]


def _settled(ctx, cfn, stack: str, change_set: str) -> dict:
    """DescribeChangeSet once its Status is terminal."""
    left = ctx.time_left()
    end = time.monotonic() + (180.0 if left is None else min(180.0, left))
    while True:
        desc = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"change set stayed {desc['Status']!r} past its budget")
        time.sleep(2)


def _drop_stack(cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise


def _propose(ctx, cfn, body: str) -> tuple[str, dict]:
    stack = ctx.unique_name("sim2real-cfneks-")
    made = cfn.create_change_set(
        StackName=stack,
        ChangeSetName="proposal",
        ChangeSetType="CREATE",
        TemplateBody=body,
        Tags=[{"Key": "sim2real", "Value": "cfn-eks-property-validation"}],
    )
    ctx.on_cleanup(lambda s=stack: _drop_stack(cfn, s))
    assert re.fullmatch(
        r"arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:changeSet/proposal/[0-9a-f-]+", made["Id"]
    ), f"CreateChangeSet returned an id of unexpected shape: {made['Id']!r}"
    return stack, _settled(ctx, cfn, stack, made["Id"])


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A change set whose AWS::EKS::Cluster carries a property outside the type's schema fails
    property validation and cannot be executed, and EKS holds no cluster by the name it gave;
    the same cluster without it validates.
    """
    cfn = ctx.client("cloudformation")
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"two subnets are needed, the network has {subnets!r}"

    eks = ctx.client("eks")
    _, good = _propose(
        ctx, cfn, _template(ctx, subnets, ctx.unique_name("sim2real-cfneks-ok-"), extra=False)
    )
    assert good["Status"] == "CREATE_COMPLETE", (
        f"the valid cluster template produced change set status {good['Status']!r}"
    )
    assert good["ExecutionStatus"] == "AVAILABLE", (
        f"the valid change set has ExecutionStatus {good['ExecutionStatus']!r}"
    )
    planned = [
        (c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
         c["ResourceChange"]["ResourceType"])
        for c in good["Changes"]
    ]
    assert planned == [("Add", _LOGICAL, "AWS::EKS::Cluster")], (
        f"the valid change set plans {planned!r}"
    )

    refused_name = ctx.unique_name("sim2real-cfneks-bad-")
    stack, bad = _propose(ctx, cfn, _template(ctx, subnets, refused_name, extra=True))
    assert bad["Status"] == "FAILED", (
        f"a cluster with property {_EXTRA} produced change set status {bad['Status']!r}"
    )
    assert bad["ExecutionStatus"] == "UNAVAILABLE", (
        f"the refused change set has ExecutionStatus {bad['ExecutionStatus']!r}"
    )

    events = cfn.describe_events(ChangeSetName=bad["ChangeSetId"])["OperationEvents"]
    failures = [
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationPath"))
        for e in events
        if e.get("EventType") == "VALIDATION_ERROR"
    ]
    assert failures == [
        (_LOGICAL, "AWS::EKS::Cluster", "PROPERTY_VALIDATION", "FAILED",
         f"/Resources/{_LOGICAL}/Properties/{_EXTRA}")
    ], f"the refused change set reported validation failures {failures!r}"

    try:
        cfn.execute_change_set(StackName=stack, ChangeSetName=bad["ChangeSetId"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("ExecuteChangeSet accepted a change set that failed validation")
    assert got == (
        "InvalidChangeSetStatus",
        f"ChangeSet [{bad['ChangeSetId']}] cannot be executed in its current status of [FAILED]",
    ), f"executing the failed change set was answered with {got!r}"

    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "REVIEW_IN_PROGRESS", f"the refused stack moved to {status!r}"
    resources = cfn.describe_stack_resources(StackName=stack)["StackResources"]
    assert resources == [], f"the refused stack holds resources: {resources!r}"

    try:
        eks.describe_cluster(name=refused_name)
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("EKS describes the cluster the refused change set named")
    assert absent == ("ResourceNotFoundException", f"No cluster found for name: {refused_name}."), (
        f"DescribeCluster for the refused template's cluster answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
