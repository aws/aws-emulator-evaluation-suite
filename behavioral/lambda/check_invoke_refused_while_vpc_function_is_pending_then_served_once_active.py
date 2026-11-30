"""invoke-refused-while-vpc-function-is-pending-then-served-once-active."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-refused-while-vpc-function-is-pending-then-served-once-active"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = (
    "def echo(event, context):\n"
    "    print('ran ' + event['tag'])\n"
    "    return {'tag': event['tag']}\n"
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("echo.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _budget(ctx, cap_s: float, reserve_s: float = 90.0) -> float:
    return max(30.0, min(cap_s, _time_left(ctx) - reserve_s))


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _lambda_enis(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    return [n["NetworkInterfaceId"] for page in pages for n in page["NetworkInterfaces"]]


def _network(ctx, ec2) -> tuple:
    """A private VPC with one subnet and a security group that admits nothing."""
    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-pendinv-")}]}]

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                         TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(GroupName=ctx.unique_name("sim2real-pendinv-sg-"),
                                   Description="sim2real function egress only", VpcId=vpc,
                                   TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             "InvalidGroup.NotFound"))
    return subnet, sg


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pendinv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _release(ctx, lam, ec2, fn: str, subnet: str) -> None:
    """Delete the function, then wait until Lambda has released its network interfaces."""
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _lambda_enis(ec2, subnet), lambda enis: enis == [],
          _budget(ctx, 1500.0, reserve_s=45.0), "release of the function's network interfaces")


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ran(logs, group: str, tag: str) -> list:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern=f'"ran {tag}"')
        return [e["message"] for page in pages for e in page["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoke of a function created in a VPC is refused with ResourceConflictException while it is
    Pending, runs nothing, and the same request is served once the function is Active.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-invocation.html
    """
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    role_arn = _role(ctx)
    subnet, sg = _network(ctx, ec2)
    fn = ctx.unique_name("sim2real-pendinv-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    vpc_config = {"SubnetIds": [subnet], "SecurityGroupIds": [sg]}
    # A new role can take a few seconds before Lambda may assume it.
    for attempt in range(10):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="echo.echo",
                Code={"ZipFile": _zip()}, MemorySize=128, Timeout=10, VpcConfig=vpc_config,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 8))
    else:
        raise AssertionError("the execution role was never usable by Lambda")
    ctx.on_cleanup(lambda: _release(ctx, lam, ec2, fn, subnet))

    tag = ctx.unique_name("t-")
    request = json.dumps({"tag": tag}).encode()
    early = _refusal(lambda: lam.invoke(FunctionName=fn, Payload=request))
    assert created["State"] == "Pending", (
        f"CreateFunction of a VPC function reported State {created['State']!r}, not Pending")
    assert early == (
        "ResourceConflictException",
        "The operation cannot be performed at this time. "
        "The function is currently in the following state: Pending",
    ), f"Invoke on the Pending function was answered {early!r}"

    active = _poll(lambda: lam.get_function_configuration(FunctionName=fn),
                   lambda c: c["State"] in ("Active", "Failed"), _budget(ctx, 600.0),
                   "a settled function state")
    assert active["State"] == "Active", (
        f"the VPC function settled in {active['State']!r}: {active.get('StateReason')!r}")
    assert active["VpcConfig"]["SubnetIds"] == [subnet], (
        f"the Active function reports VpcConfig {active['VpcConfig']!r}")

    served = lam.invoke(FunctionName=fn, Payload=request)
    assert served["StatusCode"] == 200 and "FunctionError" not in served, (
        f"the identical Invoke on the Active function answered {served!r}")
    assert json.loads(served["Payload"].read()) == {"tag": tag}, "the handler echoed another tag"

    # The served request logs its tag once; the refused one must not have logged it earlier.
    lines = _poll(lambda: _ran(logs, f"/aws/lambda/{fn}", tag), bool, _budget(ctx, 180.0),
                  "the served invocation's log line")
    assert len(lines) == 1, f"one served Invoke left {len(lines)} log lines: {lines!r}"

    _release(ctx, lam, ec2, fn, subnet)
    gone = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert gone == ("ResourceNotFoundException",
                    f"Function not found: {created['FunctionArn']}"), (
        f"GetFunction after the delete answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
