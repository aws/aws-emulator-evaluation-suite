"""managed-instances-version-past-30-minute-timeout-serves-sync-and-async-invoke."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-version-past-30-minute-timeout-serves-sync-and-async-invoke"
GROUP = "invocation-modes"
SERVICES = ["lambda"]

# A Managed Instances timeout past 1800 s applies to asynchronous invocations; a synchronous one
# keeps the 1800 s ceiling.
_LONG_TIMEOUT_S = 5400
_SYNC_CEILING_MS = 1800 * 1000
_BASIC_LOGS = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_ASSUMED_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})
# The EC2 actions Lambda takes, as the managed-instance operator, inside the check's own subnet.
_SCALER_GRANTS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "Inspect", "Effect": "Allow", "Resource": "*",
         "Action": ["ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings",
                    "ec2:DescribeInstanceTypes", "ec2:DescribeInstances",
                    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"]},
        {"Sid": "PlaceInNetwork", "Effect": "Allow",
         "Action": ["ec2:CreateNetworkInterface", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:security-group/*", "arn:aws:ec2:*:*:subnet/*"]},
        {"Sid": "AmazonImagesOnly", "Effect": "Allow", "Action": "ec2:RunInstances",
         "Resource": "arn:aws:ec2:*:*:image/*",
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Sid": "OperatedResources", "Effect": "Allow",
         "Action": ["ec2:AttachNetworkInterface", "ec2:CreateTags", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {
             "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
    ],
})
_HANDLER = (
    "def handler(event, context):\n"
    "    return {'mark': event['mark'], 'left_ms': context.get_remaining_time_in_millis()}\n"
)
# The on-success destination logs what the asynchronous invocation returned.
_SINK = (
    "import json\n\n\n"
    "def handler(event, context):\n"
    "    out = event['responsePayload']\n"
    "    print(json.dumps({'served': out['mark'], 'left_ms': out['left_ms']}))\n"
)
_NOT_YET_USABLE = ("role", "permission", "security group IDs are invalid", "subnet IDs are invalid")
_INSTANCE_LIVE = ["pending", "running", "shutting-down", "stopping", "stopped"]


def _cap(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 60.0))


def _wait_for(read, ok, limit_s: float, what: str):
    """Read until ``ok(value)``; raise with the last value once ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached within {limit_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _swallow_missing(call, *missing: str):
    """Run a delete; only the named not-found codes mean the resource is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _after_settling(call, limit_s: float):
    """Retry ``call`` while a fresh role, subnet or group is not yet usable by Lambda."""
    stop = time.monotonic() + limit_s
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidParameterValueException" and any(
                hint in err["Message"] for hint in _NOT_YET_USABLE)
            if not settling or attempt == 9 or time.monotonic() > stop:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("retries exhausted")


def _net_delete(call):
    """Delete a subnet, group or VPC, waiting out interfaces that are still detaching."""
    stop = time.monotonic() + 420.0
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
            time.sleep(min(2 ** attempt, 60))


def _drop_role(iam, name: str, inline: str | None = None, attached: str | None = None) -> None:
    if inline:
        _swallow_missing(lambda: iam.delete_role_policy(RoleName=name, PolicyName=inline),
                         "NoSuchEntity")
    if attached:
        _swallow_missing(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=attached),
                         "NoSuchEntity")
    _swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 90.0) -> None:
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _swallow_missing(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException")
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _instances_in(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        IncludeManagedResources=True,
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]},
                 {"Name": "instance-state-name", "Values": _INSTANCE_LIVE}])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _retire(ctx, lam, ec2, function: str, provider: str, subnet_id: str) -> None:
    """Delete the function, then its capacity provider, and wait until every instance is gone."""
    _swallow_missing(lambda: lam.delete_function(FunctionName=function),
                     "ResourceNotFoundException")
    stop = time.monotonic() + _cap(ctx, 900.0)
    for attempt in range(10):
        try:
            lam.delete_capacity_provider(CapacityProviderName=provider)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            if code != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))

    def provider_gone():
        try:
            lam.get_capacity_provider(CapacityProviderName=provider)
            return False
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise

    _wait_for(provider_gone, bool, max(5.0, stop - time.monotonic()), "capacity provider deleted")
    _wait_for(lambda: _instances_in(ec2, subnet_id), lambda ids: ids == [],
              max(5.0, stop - time.monotonic()), "managed instances terminated")


def _served_marks(logs, group: str) -> dict:
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"served"')
        events = [e["message"] for p in pages for e in p["events"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return {}
    rows = [json.loads(m) for m in events if m.lstrip().startswith("{")]
    return {r["served"]: r["left_ms"] for r in rows}


def _code_zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("mode.py", source)
    return buf.getvalue()


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it matches the documented ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have the documented form: {value!r}")
    return value


def _arn(ctx, service: str, resource: str) -> str:
    """The full-match pattern of an ARN in this account, regional unless ``service`` is iam."""
    region = "" if service == "iam" else re.escape(ctx.region)
    return (rf"arn:aws[a-z-]*:{service}:{region}:{re.escape(ctx.account)}:"
            rf"{re.escape(resource)}")


def _active_version(ctx, lam, function: str) -> str:
    version = _shaped(lam.publish_version(FunctionName=function)["Version"], r"[1-9][0-9]*",
                      "the published version")
    cfg = _wait_for(lambda: lam.get_function_configuration(FunctionName=function,
                                                           Qualifier=version),
                    lambda c: c["State"] in ("Active", "Failed"), _cap(ctx, 900.0),
                    f"version {version} settled")
    assert cfg["State"] == "Active", (
        f"version {version} settled {cfg['State']!r}: {cfg.get('StateReason')!r}")
    return version


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Managed Instances version with a 5400 s timeout serves a RequestResponse Invoke under the
    1800 s synchronous ceiling and an Event Invoke under its own 5400 s deadline.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-best-practices.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-lmimode-")
    function = ctx.unique_name("sim2real-lmimode-fn-")
    marker = [{"Key": "sim2real", "Value": label}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in the region"

    def spec(kind):
        return [{"ResourceType": kind, "Tags": marker}]

    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the VPC id")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.16.0/22",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the subnet id")
    group_id = ec2.create_security_group(GroupName=label, Description="sim2real managed instances",
                                         VpcId=vpc_id,
                                         TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _net_delete(lambda: ec2.delete_security_group(GroupId=group_id)))
    _shaped(group_id, r"sg-[0-9a-f]{8,17}", "the security group id")

    scaler = ctx.unique_name("sim2real-lmimode-op-")
    scaler_arn = iam.create_role(RoleName=scaler, AssumeRolePolicyDocument=_ASSUMED_BY_LAMBDA,
                                 Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, scaler, inline="scaler"))
    _shaped(scaler_arn, _arn(ctx, "iam", f"role/{scaler}"), "the operator role ARN")
    iam.put_role_policy(RoleName=scaler, PolicyName="scaler", PolicyDocument=_SCALER_GRANTS)
    runner = ctx.unique_name("sim2real-lmimode-ex-")
    runner_arn = iam.create_role(RoleName=runner, AssumeRolePolicyDocument=_ASSUMED_BY_LAMBDA,
                                 Tags=marker)["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, runner, inline="destination", attached=_BASIC_LOGS))
    _shaped(runner_arn, _arn(ctx, "iam", f"role/{runner}"), "the execution role ARN")
    iam.attach_role_policy(RoleName=runner, PolicyArn=_BASIC_LOGS)

    sink = ctx.unique_name("sim2real-lmimode-sink-")
    group = f"/aws/lambda/{sink}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _after_settling(lambda: lam.create_function(
        FunctionName=sink, Runtime="python3.13", Role=runner_arn, Handler="mode.handler",
        Code={"ZipFile": _code_zip(_SINK)}, MemorySize=128, Timeout=10,
        Tags={"sim2real": label}), _cap(ctx, 150.0))
    ctx.on_cleanup(lambda: _swallow_missing(lambda: lam.delete_function(FunctionName=sink),
                                            "ResourceNotFoundException"))
    sink_arn = _wait_for(lambda: lam.get_function_configuration(FunctionName=sink),
                         lambda c: c["State"] != "Pending", _cap(ctx, 120.0),
                         "destination function created")["FunctionArn"]
    _shaped(sink_arn, _arn(ctx, "lambda", f"function:{sink}"), "the destination function ARN")
    iam.put_role_policy(RoleName=runner, PolicyName="destination", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": sink_arn}]}))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/capacity-provider/{label}"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    ctx.on_cleanup(lambda: _retire(ctx, lam, ec2, function, label, subnet_id))

    _after_settling(lambda: lam.create_capacity_provider(
        CapacityProviderName=label,
        VpcConfig={"SubnetIds": [subnet_id], "SecurityGroupIds": [group_id]},
        PermissionsConfig={"CapacityProviderOperatorRoleArn": scaler_arn},
        InstanceRequirements={"Architectures": ["x86_64"]},
        CapacityProviderScalingConfig={"MaxVCpuCount": 16},
        Tags={"sim2real": label},
    ), _cap(ctx, 150.0))
    provider = _wait_for(
        lambda: lam.get_capacity_provider(CapacityProviderName=label)["CapacityProvider"],
        lambda c: c["State"] in ("Active", "Failed"), _cap(ctx, 300.0), "capacity provider settled")
    assert provider["State"] == "Active", f"capacity provider settled {provider['State']!r}"
    _shaped(provider["CapacityProviderArn"], _arn(ctx, "lambda", f"capacity-provider:{label}"),
            "the capacity provider ARN")

    _after_settling(lambda: lam.create_function(
        FunctionName=function, Runtime="python3.13", Role=runner_arn, Handler="mode.handler",
        Code={"ZipFile": _code_zip(_HANDLER)}, MemorySize=2048, Timeout=_LONG_TIMEOUT_S,
        Architectures=["x86_64"], Tags={"sim2real": label},
        CapacityProviderConfig={"LambdaManagedInstancesCapacityProviderConfig": {
            "CapacityProviderArn": provider["CapacityProviderArn"]}},
    ), _cap(ctx, 150.0))
    latest = _wait_for(lambda: lam.get_function_configuration(FunctionName=function),
                       lambda c: c["State"] != "Pending", _cap(ctx, 300.0), "function created")
    # On a capacity provider only published versions serve invocations.
    assert (latest["State"], latest["Timeout"]) == ("ActiveNonInvocable", _LONG_TIMEOUT_S), (
        f"function settled {latest['State']!r} with Timeout {latest['Timeout']!r}")

    version = _active_version(ctx, lam, function)
    pinned = lam.get_function_configuration(FunctionName=function, Qualifier=version)
    assert pinned["Timeout"] == _LONG_TIMEOUT_S, f"version {version} reports {pinned['Timeout']!r}"

    sync_mark = ctx.unique_name("sync-")
    served = lam.invoke(FunctionName=function, Qualifier=version, InvocationType="RequestResponse",
                        Payload=json.dumps({"mark": sync_mark}).encode())
    assert (served["StatusCode"], served.get("FunctionError"), served["ExecutedVersion"]) == (
        200, None, version), f"RequestResponse Invoke answered {served!r}"
    body = json.loads(served["Payload"].read())
    assert body["mark"] == sync_mark, f"the synchronous handler returned {body!r}"
    assert 0 < body["left_ms"] <= _SYNC_CEILING_MS, (
        f"a synchronous invocation started with {body['left_ms']!r} ms left; the synchronous "
        f"ceiling is {_SYNC_CEILING_MS} ms")

    _after_settling(lambda: lam.put_function_event_invoke_config(
        FunctionName=function, Qualifier=version, MaximumRetryAttempts=0,
        DestinationConfig={"OnSuccess": {"Destination": sink_arn}}), _cap(ctx, 120.0))
    event_mark = ctx.unique_name("event-")
    queued = lam.invoke(FunctionName=function, Qualifier=version, InvocationType="Event",
                        Payload=json.dumps({"mark": event_mark}).encode())
    assert queued["StatusCode"] == 202, f"Event Invoke answered {queued['StatusCode']!r}"
    seen = _wait_for(lambda: _served_marks(logs, group), lambda got: event_mark in got,
                     _cap(ctx, 300.0), "the asynchronous result delivered to the destination")
    assert sync_mark not in seen, f"the synchronous invocation reached the destination: {seen!r}"
    assert _SYNC_CEILING_MS < seen[event_mark] <= _LONG_TIMEOUT_S * 1000, (
        f"an asynchronous invocation started with {seen[event_mark]!r} ms left; its timeout is "
        f"{_LONG_TIMEOUT_S * 1000} ms")

    _retire(ctx, lam, ec2, function, label, subnet_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
