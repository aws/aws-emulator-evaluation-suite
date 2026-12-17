"""interface-endpoint-policy-serves-get-schedule-while-list-schedules-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-endpoint-policy-serves-get-schedule-while-list-schedules-rejected"
GROUP = "interface-endpoint"
SERVICES = ["ec2", "scheduler"]

_TAG = {"sim2real": "scheduler-interface-endpoint"}
_ENDPOINT_BUDGET_S = 600.0

# Runs inside the VPC, which has no route out but the interface endpoint the event names.
_CALLER = """
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


def handler(event, context):
    client = boto3.client("scheduler", endpoint_url="https://" + event["host"],
                          config=Config(connect_timeout=5, read_timeout=15,
                                        retries={"max_attempts": 1}))
    try:
        if event["op"] == "get":
            got = client.get_schedule(Name=event["name"])
            return {"ok": {"name": got["Name"], "input": got["Target"]["Input"]}}
        listed = client.list_schedules(NamePrefix=event["name"])["Schedules"]
        return {"ok": {"names": [s["Name"] for s in listed]}}
    except ClientError as exc:
        return {"refused": [exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")]}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, *, budget_s: float, what: str):
    """``read()`` until ``done(value)``; raises naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, service: str, statements: list[dict]) -> tuple[str, str]:
    """A role ``service`` may assume carrying ``statements`` inline; returns (name, ARN)."""
    name = ctx.unique_name("sim2real-xsvc-vpce-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"role ARN has an unexpected shape: {arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role_policy(RoleName=r, PolicyName="inline"),
                             "NoSuchEntity"))
    return name, arn


def _endpoint_policy(principal: str, actions: list[str], resource: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": principal}, "Action": actions, "Resource": resource}]})


def _call(lam, function: str, event: dict) -> dict:
    """One synchronous invoke of the in-VPC caller; a raised handler comes back as ``raised``."""
    out = lam.invoke(FunctionName=function, Payload=json.dumps(event).encode())
    body = json.loads(out["Payload"].read())
    if out.get("FunctionError"):
        return {"raised": body}
    return body


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Scheduler API calls travel through its interface endpoint from a VPC with no other route: the
    endpoint policy that allows only GetSchedule serves that call and refuses ListSchedules to a
    principal whose IAM policy allows both, naming the endpoint policy, until it allows that too.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/vpc-endpoints.html
    """
    ec2 = ctx.client("ec2")
    sch = ctx.client("scheduler")
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    net = ctx.network()

    queue_name = ctx.unique_name("sim2real-xsvc-vpce-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(queue_name)}", queue_url), (
        f"queue URL has an unexpected shape: {queue_url!r}")
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}",
                        queue_arn), f"queue ARN has an unexpected shape: {queue_arn!r}"
    _, target_role = _role(ctx, iam, "scheduler.amazonaws.com",
                           [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}])

    schedule = ctx.unique_name("sim2real-xsvc-vpce-")
    body = json.dumps({"marker": schedule})
    for attempt in range(10):
        try:
            schedule_arn = sch.create_schedule(
                Name=schedule, ScheduleExpression="rate(1 day)", State="DISABLED",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": queue_arn, "RoleArn": target_role, "Input": body})["ScheduleArn"]
            break
        except ClientError as exc:
            # The new target role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9 \
                    or "role" not in exc.response["Error"].get("Message", "").lower():
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda n=schedule: sch.delete_schedule(Name=n), "ResourceNotFoundException"))
    m = re.fullmatch(rf"arn:([^:]+):scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule/default/"
                     rf"{re.escape(schedule)}", schedule_arn)
    assert m, f"schedule ARN has an unexpected shape: {schedule_arn!r}"
    partition = m.group(1)

    caller_role_name, caller_role = _role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["scheduler:GetSchedule", "scheduler:ListSchedules"], "Resource": "*"},
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface",
            "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]}])

    service = f"com.amazonaws.{ctx.region}.scheduler"
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert [d["ServiceName"] for d in details] == [service], f"endpoint services listed {details!r}"
    zones = details[0]["AvailabilityZones"]
    subnets = [net.subnets[z] for z in net.availability_zones if z in zones][:2]
    assert len(subnets) == 2, f"only {len(subnets)} subnet(s) lie in the zones {zones!r} serving {service}"

    for attempt in range(10):
        try:
            endpoint = ec2.create_vpc_endpoint(
                VpcEndpointType="Interface", VpcId=net.vpc_id, ServiceName=service, SubnetIds=subnets,
                SecurityGroupIds=[net.security_group_id], PrivateDnsEnabled=False,
                PolicyDocument=_endpoint_policy(caller_role, ["scheduler:GetSchedule"], schedule_arn),
                TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": [
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vpce-")},
                    *[{"Key": k, "Value": v} for k, v in _TAG.items()]]}])["VpcEndpoint"]
            break
        except ClientError as exc:
            # A just-created role is not yet a principal the endpoint policy may name.
            if exc.response["Error"]["Code"] != "InvalidPolicyDocument" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    endpoint_id = endpoint["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda e=endpoint_id: ec2.delete_vpc_endpoints(VpcEndpointIds=[e]),
                             "InvalidVpcEndpointId.NotFound"))
    assert re.fullmatch(r"vpce-[0-9a-f]{8,17}", endpoint_id), f"endpoint id {endpoint_id!r}"
    ready = _poll(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
                  lambda e: e["State"].lower() in ("available", "failed", "rejected"),
                  budget_s=_ENDPOINT_BUDGET_S, what="the endpoint leaving pending")
    assert ready["State"].lower() == "available", f"endpoint state is {ready['State']!r}"
    host = ready["DnsEntries"][0]["DnsName"]
    assert host.startswith(f"{endpoint_id}-"), f"the first DNS entry {host!r} does not name the endpoint"

    function = ctx.unique_name("sim2real-xsvc-vpce-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("caller.py", _CALLER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function, Runtime="python3.12", Handler="caller.handler", Role=caller_role,
                Code={"ZipFile": archive.getvalue()}, Timeout=40, Tags=_TAG,
                VpcConfig={"SubnetIds": subnets, "SecurityGroupIds": [net.security_group_id]})
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=function: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    # The endpoint's name and the caller's policy settle eventually; the read is retried until served.
    for attempt in range(10):
        got = _call(lam, function, {"host": host, "op": "get", "name": schedule})
        if "ok" in got or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    assert got.get("ok") == {"name": schedule, "input": body}, f"GetSchedule through the endpoint gave {got!r}"

    refused = _call(lam, function, {"host": host, "op": "list", "name": schedule})
    session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_role_name}/{function}"
    expected = ["AccessDeniedException",
                f"User: {session} is not authorized to perform: scheduler:ListSchedules on resource: "
                f"arn:{partition}:scheduler:{ctx.region}:{ctx.account}:schedule/*/* because no VPC "
                f"endpoint policy allows the scheduler:ListSchedules action"]
    assert refused.get("refused") == expected, f"ListSchedules through the endpoint returned {refused!r}"

    public = {s["Name"] for p in sch.get_paginator("list_schedules").paginate(NamePrefix=schedule)
              for s in p["Schedules"]}
    assert public == {schedule}, f"ListSchedules on the public endpoint listed {sorted(public)!r}"

    ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, PolicyDocument=_endpoint_policy(
        caller_role, ["scheduler:GetSchedule", "scheduler:ListSchedules"], "*"))
    _poll(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
          lambda e: e["State"].lower() == "available"
          and "scheduler:ListSchedules" in json.dumps(json.loads(e["PolicyDocument"])),
          budget_s=_ENDPOINT_BUDGET_S, what="the endpoint serving its updated policy")
    # An endpoint policy change takes effect eventually; the identical call is retried until it does.
    left = ctx.time_left()
    deadline = time.monotonic() + min(_ENDPOINT_BUDGET_S, (left - 120) if left else _ENDPOINT_BUDGET_S)
    pause = 2
    while True:
        listed = _call(lam, function, {"host": host, "op": "list", "name": schedule})
        if "ok" in listed or listed.get("refused") != expected or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 30)
    assert listed == {"ok": {"names": [schedule]}}, (
        f"after the policy allowed it, ListSchedules through the endpoint returned {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
