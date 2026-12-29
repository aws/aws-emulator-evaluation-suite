"""pending-vpc-function-refuses-event-invoke-but-queues-invoke-async-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-vpc-function-refuses-event-invoke-but-queues-invoke-async-rejected"
GROUP = "function-states"
SERVICES = ["lambda"]

_VPC_ACCESS = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_SOURCE = (
    "import json\n\n\n"
    "def handler(event, context):\n"
    "    print(json.dumps({'took': event['ticket']}))\n"
    "    return event['ticket']\n"
)


def _cap(ctx, wanted_s: float, margin_s: float = 30.0) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - margin_s))


def _until(read, ok, limit_s: float, what: str):
    """Poll ``read`` until ``ok`` holds; past ``limit_s`` raise with the last value."""
    stop = time.monotonic() + limit_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _gone_ok(call, *missing: str):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _drop_net(call):
    """Delete a subnet, group or VPC, waiting while released interfaces still hold it."""
    stop = time.monotonic() + 240.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9 or time.monotonic() > stop:
                raise
            time.sleep(min(2 ** attempt, 45))


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 90.0) -> None:
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _interfaces(ec2, subnet: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet]}])
    return [n["NetworkInterfaceId"] for p in pages for n in p["NetworkInterfaces"]]


def _retire_function(ctx, lam, ec2, name: str, subnet: str) -> None:
    """Delete the function, then wait until Lambda has released its interfaces in the subnet."""
    _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    _until(lambda: _interfaces(ec2, subnet), lambda ids: ids == [], _cap(ctx, 1500.0, 60.0),
           "the function's network interfaces released")


def _refusal(call) -> tuple:
    """``(code, message)`` of the refused call; a call that is accepted raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _tickets(logs, group: str) -> set:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"took"')
        lines = [e["message"] for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return set()
    return {json.loads(m)["took"] for m in lines if m.lstrip().startswith("{")}


def _formed(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it matches the documented ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have the documented form: {value!r}")
    return value


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("ticket.py", _SOURCE)
    return buf.getvalue()


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """While a VPC function is Pending, Invoke with InvocationType Event is refused with
    ResourceConflictException and never runs, but InvokeAsync is accepted and runs once Active.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeAsync.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/functions-states.html
    """
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-iapend-")
    marker = [{"Key": "sim2real", "Value": label}]

    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no available Availability Zone in the region"
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marker}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_vpc(VpcId=vpc)))
    _formed(vpc, r"vpc-[0-9a-f]{8,17}", "the VPC id")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.4.0/24", AvailabilityZone=zone[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": marker}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_subnet(SubnetId=subnet)))
    _formed(subnet, r"subnet-[0-9a-f]{8,17}", "the subnet id")
    sg = ec2.create_security_group(GroupName=label, Description="sim2real pending function",
                                   VpcId=vpc, TagSpecifications=[
                                       {"ResourceType": "security-group", "Tags": marker}]
                                   )["GroupId"]
    ctx.on_cleanup(lambda: _drop_net(lambda: ec2.delete_security_group(GroupId=sg)))
    _formed(sg, r"sg-[0-9a-f]{8,17}", "the security group id")

    role = ctx.unique_name("sim2real-iapend-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _formed(role_arn, rf"arn:aws[a-z-]*:iam::{re.escape(ctx.account)}:role/{re.escape(role)}",
            "the execution role ARN")
    iam.attach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS)
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_VPC_ACCESS), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-iapend-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    created = None
    for attempt in range(10):  # a new role is refused until Lambda can assume it
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="ticket.handler",
                Code={"ZipFile": _zip()}, MemorySize=128, Timeout=10, Tags={"sim2real": label},
                VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [sg]})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _retire_function(ctx, lam, ec2, fn, subnet))

    refused = ctx.unique_name("refused-")
    got = _refusal(lambda: lam.invoke(FunctionName=fn, InvocationType="Event",
                                      Payload=json.dumps({"ticket": refused}).encode()))
    queued_ticket = ctx.unique_name("queued-")
    queued = lam.invoke_async(FunctionName=fn,
                              InvokeArgs=json.dumps({"ticket": queued_ticket}).encode())
    still = lam.get_function_configuration(FunctionName=fn)["State"]
    assert (created["State"], still) == ("Pending", "Pending"), (
        f"the VPC function read {created['State']!r} at create and {still!r} after both calls")
    assert got == (
        "ResourceConflictException",
        "The operation cannot be performed at this time. "
        "The function is currently in the following state: Pending",
    ), f"Invoke with InvocationType Event on the Pending function answered {got!r}"
    assert queued["Status"] == 202, f"InvokeAsync of the Pending function answered {queued!r}"

    settled = _until(lambda: lam.get_function_configuration(FunctionName=fn),
                     lambda c: c["State"] in ("Active", "Failed"), _cap(ctx, 600.0),
                     "the function's settled state")
    assert settled["State"] == "Active", (
        f"the VPC function settled {settled['State']!r}: {settled.get('StateReason')!r}")
    fn_arn = _formed(settled["FunctionArn"],
                     rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                     rf"function:{re.escape(fn)}", "the function ARN")

    start = time.monotonic()
    ran = _until(lambda: _tickets(logs, group), lambda t: queued_ticket in t, _cap(ctx, 600.0),
                 "the event InvokeAsync accepted while Pending")
    latency = time.monotonic() - start
    # The refused event must never surface, held for a window sized from the accepted one.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        ran = ran | _tickets(logs, group)
        time.sleep(2)
    assert ran == {queued_ticket}, (
        f"the function logged {sorted(ran)!r}; only {queued_ticket!r} was accepted")

    _retire_function(ctx, lam, ec2, fn, subnet)
    after = _refusal(lambda: lam.invoke_async(FunctionName=fn,
                                              InvokeArgs=json.dumps({"ticket": queued_ticket}).encode()))
    assert after == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"InvokeAsync after the delete answered {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
