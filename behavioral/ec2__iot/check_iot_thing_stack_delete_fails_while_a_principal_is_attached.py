"""iot-thing-stack-delete-fails-while-a-principal-is-attached."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iot-thing-stack-delete-fails-while-a-principal-is-attached"
GROUP = "deploy-teardown-ordering"
SERVICES = ["ec2", "iot"]

_STACK_POLL_S = 900.0
_DETACH_POLL_S = 120.0


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteStack on a stack whose AWS::IoT::Thing still has a certificate attached ends
    DELETE_FAILED with the thing and the VPC it depends on intact; detaching the principal lets the
    identical DeleteStack complete and release both.
    """
    cfn = ctx.client("cloudformation")
    iot = ctx.client("iot")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-iot-thing-stack-")
    thing = ctx.unique_name("sim2real-iot-thing-")

    ctx.on_cleanup(lambda: _delete_stack(ctx, stack))  # BEFORE the create
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(_TEMPLATE),
                     Parameters=[{"ParameterKey": "ThingName", "ParameterValue": thing}],
                     Tags=[{"Key": "sim2real:managed", "Value": "true"}])
    status = _poll(lambda: _stack_status(ctx, stack),
                   lambda s: s not in ("CREATE_IN_PROGRESS", "ROLLBACK_IN_PROGRESS"),
                   timeout_s=_STACK_POLL_S, interval_s=10.0,
                   description=f"stack {stack} left CREATE_IN_PROGRESS")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE: {_failed_resources(ctx, stack)!r}"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]}
    assert outs["ThingName"] == thing, f"the stack's ThingName output is {outs['ThingName']!r}"
    vpc = outs["VpcId"]

    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_arn, cert_id = cert["certificateArn"], cert["certificateId"]
    ctx.on_cleanup(lambda: _delete_certificate(ctx, cert_id))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(lambda: _detach_if_attached(ctx, thing, cert_arn))
    principals = iot.list_thing_principals(thingName=thing)["principals"]
    assert principals == [cert_arn], f"the thing's principals are {principals!r}, expected [{cert_arn!r}]"

    # Refused: the thing cannot be deleted while it holds a principal, so the stack delete fails.
    cfn.delete_stack(StackName=stack)
    status = _poll(lambda: _stack_status(ctx, stack), lambda s: s != "DELETE_IN_PROGRESS",
                   timeout_s=_STACK_POLL_S, interval_s=10.0,
                   description=f"stack {stack} left DELETE_IN_PROGRESS")
    assert status == "DELETE_FAILED", (
        f"DeleteStack with a principal attached to the stack's thing reached {status!r}, "
        f"expected DELETE_FAILED"
    )
    resources = {r["LogicalResourceId"]: r["ResourceStatus"]
                 for r in cfn.describe_stack_resources(StackName=stack)["StackResources"]}
    assert resources == {"Thing": "DELETE_FAILED", "Vpc": "CREATE_COMPLETE"}, (
        f"the failed delete should leave Thing DELETE_FAILED and its dependency Vpc untouched, "
        f"got {resources!r}"
    )
    assert iot.describe_thing(thingName=thing)["thingName"] == thing, "the thing must survive the failed delete"
    state = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"]
    assert state == "available", f"the VPC the thing depends on reads {state!r} after the failed delete"
    still = iot.list_thing_principals(thingName=thing)["principals"]
    assert still == [cert_arn], f"the failed delete must not detach the principal; principals are {still!r}"

    # Restore: detach the one principal, then the identical DeleteStack completes.
    iot.detach_thing_principal(thingName=thing, principal=cert_arn)
    _poll(lambda: iot.list_thing_principals(thingName=thing)["principals"], lambda p: p == [],
          timeout_s=_DETACH_POLL_S, interval_s=3.0, description=f"thing {thing} has no principals")
    status = _delete_until_settled(ctx, stack)
    assert status == "GONE", f"DeleteStack after the detach reached {status!r}, expected the stack gone"
    got = _error(lambda: iot.describe_thing(thingName=thing))
    expected = ("ResourceNotFoundException", f"Thing {ctx.account}:{thing} not found.")
    assert got == expected, f"DescribeThing on the deleted stack's thing raised {got!r}, expected {expected!r}"
    got = _error(lambda: ec2.describe_vpcs(VpcIds=[vpc]))
    expected = ("InvalidVpcID.NotFound", f"The vpc ID '{vpc}' does not exist")
    assert got == expected, f"DescribeVpcs on the deleted stack's VPC raised {got!r}, expected {expected!r}"


# ===== helpers =====
_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"ThingName": {"Type": "String"}},
    "Resources": {
        "Vpc": {
            "Type": "AWS::EC2::VPC",
            "Properties": {"CidrBlock": "10.44.0.0/16",
                           "Tags": [{"Key": "sim2real:managed", "Value": "true"}]},
        },
        # DependsOn orders the delete: the thing goes first, so its failure stops the VPC's.
        "Thing": {
            "Type": "AWS::IoT::Thing",
            "DependsOn": "Vpc",
            "Properties": {"ThingName": {"Ref": "ThingName"}},
        },
    },
    "Outputs": {
        "ThingName": {"Value": {"Ref": "Thing"}},
        "VpcId": {"Value": {"Ref": "Vpc"}},
    },
}


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result); raise naming the last observation on the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _stack_status(ctx, stack: str) -> str:
    """The stack's status, or GONE once DescribeStacks no longer resolves it."""
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _failed_resources(ctx, stack: str) -> list[str]:
    """The failed resource events, quoted into an assertion message."""
    events = ctx.client("cloudformation").describe_stack_events(StackName=stack)["StackEvents"]
    return [f"{e.get('LogicalResourceId')}: {e.get('ResourceStatus')} {e.get('ResourceStatusReason', '')}"
            for e in events if "FAILED" in (e.get("ResourceStatus") or "")][:5]


def _delete_until_settled(ctx, stack: str) -> str:
    """DeleteStack, retried while a just-detached principal is still visible to the thing's delete."""
    deadline = time.monotonic() + _STACK_POLL_S
    while True:
        ctx.client("cloudformation").delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(ctx, stack), lambda s: s != "DELETE_IN_PROGRESS",
                       timeout_s=_STACK_POLL_S, interval_s=10.0,
                       description=f"stack {stack} left DELETE_IN_PROGRESS")
        if status != "DELETE_FAILED" or time.monotonic() >= deadline:
            return status
        time.sleep(2.0)  # the detach propagates asynchronously


def _delete_stack(ctx, stack: str) -> None:
    """Teardown: delete the stack and raise unless it is gone."""
    if _stack_status(ctx, stack) == "GONE":
        return
    status = _delete_until_settled(ctx, stack)
    if status != "GONE":
        raise AssertionError(f"stack {stack} did not delete: {status!r} {_failed_resources(ctx, stack)!r}")


def _detach_if_attached(ctx, thing: str, cert_arn: str) -> None:
    """Teardown: detach the certificate from the thing unless the body already did."""
    iot = ctx.client("iot")
    try:
        principals = iot.list_thing_principals(thingName=thing)["principals"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if cert_arn in principals:
        iot.detach_thing_principal(thingName=thing, principal=cert_arn)


def _delete_certificate(ctx, cert_id: str) -> None:
    """Teardown: delete the (inactive) certificate, retrying while a detach is still propagating."""
    iot = ctx.client("iot")
    deadline = time.monotonic() + _DETACH_POLL_S
    while True:
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "DeleteConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
