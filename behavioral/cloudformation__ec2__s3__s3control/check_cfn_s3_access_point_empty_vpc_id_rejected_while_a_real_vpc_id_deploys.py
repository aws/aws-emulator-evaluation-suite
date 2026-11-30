"""cfn-s3-access-point-empty-vpc-id-rejected-while-a-real-vpc-id-deploys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-access-point-empty-vpc-id-rejected-while-a-real-vpc-id-deploys"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2", "s3", "s3control"]

_FINAL = frozenset({"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"})


def _twin(bucket: str, ap: str, vpc_id) -> dict:
    return {
        "Resources": {
            "Objects": {"Type": "AWS::S3::Bucket", "Properties": {"BucketName": bucket}},
            "Door": {
                "Type": "AWS::S3::AccessPoint",
                "Properties": {"Bucket": {"Ref": "Objects"}, "Name": ap,
                               "VpcConfiguration": {"VpcId": vpc_id}},
            },
        },
    }


def _with_vpc(bucket: str, ap: str, run_tag: str) -> str:
    body = _twin(bucket, ap, {"Ref": "Lan"})
    body["Resources"]["Lan"] = {
        "Type": "AWS::EC2::VPC",
        "Properties": {"CidrBlock": "10.77.0.0/16", "Tags": [{"Key": "sim2real", "Value": run_tag}]},
    }
    return json.dumps(body)


def _settled(cfn, stack: str, wait_s: float = 360.0) -> str:
    """Stack status once it is out of progress; raises when ``wait_s`` passes first."""
    limit = time.monotonic() + wait_s
    while True:
        current = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if current in _FINAL:
            return current
        if time.monotonic() > limit:
            raise AssertionError(f"{stack} still {current!r} after {wait_s:.0f}s")
        time.sleep(4)


def _destroy(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 180})


def _op_validation(cfn, stack: str) -> list[tuple]:
    """(logical id, reason, path) of the stack's VALIDATION_ERROR operation events."""
    acc: list[tuple] = []
    params = {"StackName": stack}
    while True:
        page = cfn.describe_events(**params)
        acc.extend((e.get("LogicalResourceId"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
                   for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return acc
        params["NextToken"] = page["NextToken"]


def _code_and_message(fn) -> tuple:
    """(code, message) ``fn`` is refused with; a successful call fails the check."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call returned {value!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An empty VpcId clears the stack's validation but S3 refuses the access point's create, so the
    stack rolls back leaving neither access point nor bucket, while a twin naming the stack's own
    VPC deploys with a VPC network origin.
    """
    cfn = ctx.client("cloudformation")
    s3control = ctx.client("s3control")
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    ok_ap = ctx.unique_name("sim2real-apvpcid-ok-")
    ok_stack = ctx.unique_name("sim2real-xsvc-apvpcid-ok-")
    cfn.create_stack(StackName=ok_stack, TemplateBody=_with_vpc(
        ctx.unique_name("sim2real-xsvc-apvpcid-ok-"), ok_ap, CHECK), Tags=labels)
    ctx.on_cleanup(lambda: _destroy(cfn, ok_stack))
    state = _settled(cfn, ok_stack)
    assert state == "CREATE_COMPLETE", f"the real-VPC twin settled as {state!r}"
    lan = cfn.describe_stack_resource(
        StackName=ok_stack, LogicalResourceId="Lan")["StackResourceDetail"]["PhysicalResourceId"]
    assert [v["VpcId"] for v in ec2.describe_vpcs(VpcIds=[lan])["Vpcs"]] == [lan], (
        "the twin's VPC does not read back by its physical id")
    ok = s3control.get_access_point(AccountId=ctx.account, Name=ok_ap)
    assert (ok["NetworkOrigin"], ok.get("VpcConfiguration", {}).get("VpcId") == lan) == ("VPC", True), (
        f"the twin access point has origin {ok['NetworkOrigin']!r} and vpc "
        f"{'matching' if ok.get('VpcConfiguration', {}).get('VpcId') == lan else 'not matching'} its VPC")

    bad_ap = ctx.unique_name("sim2real-apvpcid-bad-")
    bad_bucket = ctx.unique_name("sim2real-xsvc-apvpcid-bad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-apvpcid-bad-")
    cfn.create_stack(StackName=bad_stack, TemplateBody=json.dumps(_twin(bad_bucket, bad_ap, "")),
                     Tags=labels)
    ctx.on_cleanup(lambda: _destroy(cfn, bad_stack))
    state = _settled(cfn, bad_stack)
    assert state == "ROLLBACK_COMPLETE", f"the empty-VpcId stack settled as {state!r}"
    flagged = _op_validation(cfn, bad_stack)
    assert flagged == [], f"the empty VpcId was expected to clear stack validation, got {flagged!r}"
    per_resource: dict[str, list[str]] = {}
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=bad_stack):
        for event in page["StackEvents"]:
            per_resource.setdefault(event["LogicalResourceId"], []).insert(0, event["ResourceStatus"])
    door, objects = per_resource.get("Door", []), per_resource.get("Objects", [])
    assert door[-2:] == ["CREATE_FAILED", "DELETE_COMPLETE"], (
        f"the access point's statuses were {door!r}; expected its create refused, then cleaned up")
    assert objects[-1:] == ["DELETE_COMPLETE"] and "CREATE_COMPLETE" in objects, (
        f"the bucket's statuses were {objects!r}; expected it created, then rolled back")
    missing = _code_and_message(lambda: s3control.get_access_point(AccountId=ctx.account, Name=bad_ap))
    assert missing == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"reading the refused access point gave {missing!r}")
    absent = _code_and_message(lambda: s3.head_bucket(Bucket=bad_bucket))
    assert absent == ("404", "Not Found"), f"the rolled-back bucket still answers HeadBucket: {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
