"""deploy-cloudcontrol-rejects-ecs-service-physical-id-reads-other-stack-types."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudcontrol-rejects-ecs-service-physical-id-reads-other-stack-types"
GROUP = "deploy"
SERVICES = ["cloudcontrol", "cloudformation"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def masked(text, account, *names, ids=()):
    """``text`` masking Request ID, RequestToken, SDK Attempt Count, account, run names and ids."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    for generated in ids:
        text = text.replace(generated, "<id>")
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def expect_error(fn, code, message, mask, undo=None):
    """Assert ``fn()`` raises ``code`` with ``mask(message)`` equal to ``message``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), mask(exc.response["Error"].get("Message", "")))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


_LB = "AWS::ElasticLoadBalancingV2::LoadBalancer"
_LISTENER = "AWS::ElasticLoadBalancingV2::Listener"
_TG = "AWS::ElasticLoadBalancingV2::TargetGroup"
_TASKDEF = "AWS::ECS::TaskDefinition"
_SERVICE = "AWS::ECS::Service"
_ASG = "AWS::AutoScaling::AutoScalingGroup"
_VPCES = "AWS::EC2::VPCEndpointService"
_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_PORT = 8080


def _template(name, zone):
    """One internal NLB fronting a listener, target group and endpoint service; ECS and ASG at 0."""
    res = {
        "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.61.0.0/16"}},
        "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.61.4.0/24", "AvailabilityZone": zone}},
        "Sg": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real task group without ingress", "VpcId": {"Ref": "Vpc"}}},
        "Nlb": {"Type": _LB, "Properties": {
            "Name": name, "Type": "network", "Scheme": "internal",
            "Subnets": [{"Ref": "Subnet"}]}},
        "Targets": {"Type": _TG, "Properties": {
            "Name": name, "Protocol": "TCP", "Port": _PORT, "TargetType": "ip",
            "VpcId": {"Ref": "Vpc"}}},
        "Listener": {"Type": _LISTENER, "Properties": {
            "LoadBalancerArn": {"Ref": "Nlb"}, "Protocol": "TCP", "Port": _PORT,
            "DefaultActions": [{"Type": "forward", "TargetGroupArn": {"Ref": "Targets"}}]}},
        "EndpointService": {"Type": _VPCES, "Properties": {
            "AcceptanceRequired": True, "NetworkLoadBalancerArns": [{"Ref": "Nlb"}]}},
        "Cluster": {"Type": "AWS::ECS::Cluster", "Properties": {"ClusterName": name}},
        "TaskDef": {"Type": _TASKDEF, "Properties": {
            "Family": name, "Cpu": "256", "Memory": "512", "NetworkMode": "awsvpc",
            "RequiresCompatibilities": ["FARGATE"],
            "ContainerDefinitions": [{
                "Name": "worker", "Image": _IMAGE, "Essential": True,
                "Command": ["true"]}]}},
        "Service": {"Type": _SERVICE, "Properties": {
            "ServiceName": name, "Cluster": {"Ref": "Cluster"},
            "TaskDefinition": {"Ref": "TaskDef"}, "DesiredCount": 0, "LaunchType": "FARGATE",
            "NetworkConfiguration": {"AwsvpcConfiguration": {
                "AssignPublicIp": "DISABLED", "Subnets": [{"Ref": "Subnet"}],
                "SecurityGroups": [{"Ref": "Sg"}]}}}},
        "LaunchTemplate": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
            "LaunchTemplateName": name, "LaunchTemplateData": {
                "ImageId": "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/"
                           "al2023-ami-kernel-default-x86_64}}",
                "InstanceType": "t3.micro"}}},
        "Group": {"Type": _ASG, "Properties": {
            "AutoScalingGroupName": name, "MinSize": "0", "MaxSize": "0",
            "DesiredCapacity": "0", "VPCZoneIdentifier": [{"Ref": "Subnet"}],
            "LaunchTemplate": {"LaunchTemplateId": {"Ref": "LaunchTemplate"},
                               "Version": {"Fn::GetAtt": ["LaunchTemplate",
                                                          "LatestVersionNumber"]}}}},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": res})


def _zone(ec2):
    """An available zone that offers the launch template's instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers t3.micro: {sorted(offered)!r}"
    return usable[0]


def _physical_id(cf, stack_id, logical_id, pattern):
    """DescribeStackResource's PhysicalResourceId, shape-checked against ``pattern``."""
    pid = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical_id)[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(pattern, pid), f"{logical_id} physical id {pid!r} !~ {pattern!r}"
    return pid


def _delete_revision(ecs, revision):
    """Delete a task definition revision; a stack delete only deregisters it (INACTIVE)."""
    try:
        td = ecs.describe_task_definition(taskDefinition=revision)["taskDefinition"]
    except ClientError as exc:
        err = exc.response["Error"]
        if (err.get("Code"), err.get("Message")) == (
                "ClientException", "Unable to describe task definition."):
            return
        raise
    if td["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=td["taskDefinitionArn"])
    failures = ecs.delete_task_definitions(taskDefinitions=[td["taskDefinitionArn"]])["failures"]
    if failures:
        raise AssertionError(f"task definition {revision} not deleted: {failures!r}")


def _read(cc, type_name, identifier):
    """GetResource's ``(Identifier, parsed Properties)``."""
    desc = cc.get_resource(TypeName=type_name, Identifier=identifier)["ResourceDescription"]
    return desc["Identifier"], json.loads(desc["Properties"])


def _pick(props, *keys):
    return {k: props.get(k) for k in keys}


def _not_found(cc, mask, type_name, identifier, message):
    """GetResource on a deleted id: ResourceNotFoundException with ``message`` once masked."""
    until_raises(lambda: cc.get_resource(TypeName=type_name, Identifier=identifier))
    try:
        cc.get_resource(TypeName=type_name, Identifier=identifier)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), mask(err.get("Message", "")))
        want = ("ResourceNotFoundException", message)
        assert got == want, f"{type_name} after delete: {got!r}, expected {want!r}"
        return
    raise AssertionError(f"{type_name} {identifier!r} answered again after the stack delete")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Cloud Control GetResource refuses a stack-made ECS service's PhysicalResourceId (its ARN).

    The compound ServiceArn|Cluster id reads it, six other types read by their PhysicalResourceId,
    and after the stack is deleted every type reads not found.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_GetResource.html
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccget-")[:32]
    zone = _zone(ctx.client("ec2"))

    ecs = ctx.client("ecs")
    # Registered before the stack so it runs after the stack's delete has deregistered it.
    ctx.on_cleanup(lambda: _delete_revision(ecs, f"{name}:1"))
    stack_id = create_stack(ctx, cf, name, _template(name, zone))
    status = wait_stack(cf, stack_id, timeout_s=max(120.0, (ctx.time_left() or 1500.0) - 660.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    part, acct, region = stack_id.split(":")[1], ctx.account, ctx.region
    elb = f"arn:{part}:elasticloadbalancing:{region}:{acct}"
    hexid = "[0-9a-f]{16}"
    vpc = _physical_id(cf, stack_id, "Vpc", r"vpc-[0-9a-f]{8,17}")
    subnet = _physical_id(cf, stack_id, "Subnet", r"subnet-[0-9a-f]{8,17}")
    lt = _physical_id(cf, stack_id, "LaunchTemplate", r"lt-[0-9a-f]{17}")
    lb = _physical_id(cf, stack_id, "Nlb", re.escape(f"{elb}:loadbalancer/net/{name}/") + hexid)
    lb_tail = lb.split("/", 1)[1]
    listener = _physical_id(cf, stack_id, "Listener",
                            re.escape(f"{elb}:listener/{lb_tail}/") + hexid)
    tg = _physical_id(cf, stack_id, "Targets", re.escape(f"{elb}:targetgroup/{name}/") + hexid)
    taskdef = _physical_id(cf, stack_id, "TaskDef",
                           re.escape(f"arn:{part}:ecs:{region}:{acct}:task-definition/{name}:1"))
    service = _physical_id(cf, stack_id, "Service",
                           re.escape(f"arn:{part}:ecs:{region}:{acct}:service/{name}/{name}"))
    group = _physical_id(cf, stack_id, "Group", re.escape(name))
    vpces = _physical_id(cf, stack_id, "EndpointService", r"vpce-svc-[0-9a-f]{17}")
    _physical_id(cf, stack_id, "Cluster", re.escape(name))

    ident, props = _read(cc, _LB, lb)
    got = (ident, _pick(props, "LoadBalancerArn", "LoadBalancerName", "Scheme", "Type",
                        "Subnets"))
    want = (lb, {"LoadBalancerArn": lb, "LoadBalancerName": name, "Scheme": "internal",
                 "Type": "network", "Subnets": [subnet]})
    assert got == want, f"load balancer read {got!r}, expected {want!r}"

    ident, props = _read(cc, _LISTENER, listener)
    actions = [(a.get("Type"), a.get("TargetGroupArn")) for a in props.get("DefaultActions", [])]
    got = (ident, _pick(props, "ListenerArn", "LoadBalancerArn", "Port", "Protocol"), actions)
    want = (listener, {"ListenerArn": listener, "LoadBalancerArn": lb, "Port": _PORT,
                       "Protocol": "TCP"}, [("forward", tg)])
    assert got == want, f"listener read {got!r}, expected {want!r}"

    ident, props = _read(cc, _TG, tg)
    got = (ident, _pick(props, "TargetGroupArn", "TargetGroupName", "Port", "Protocol",
                        "TargetType", "VpcId", "LoadBalancerArns"))
    want = (tg, {"TargetGroupArn": tg, "TargetGroupName": name, "Port": _PORT,
                 "Protocol": "TCP", "TargetType": "ip", "VpcId": vpc, "LoadBalancerArns": [lb]})
    assert got == want, f"target group read {got!r}, expected {want!r}"

    ident, props = _read(cc, _TASKDEF, taskdef)
    containers = [(c.get("Name"), c.get("Image"), c.get("Command"))
                  for c in props.get("ContainerDefinitions", [])]
    got = (ident, _pick(props, "TaskDefinitionArn", "Family", "Cpu", "Memory", "NetworkMode",
                        "RequiresCompatibilities"), containers)
    want = (taskdef, {"TaskDefinitionArn": taskdef, "Family": name, "Cpu": "256",
                      "Memory": "512", "NetworkMode": "awsvpc",
                      "RequiresCompatibilities": ["FARGATE"]},
            [("worker", _IMAGE, ["true"])])
    assert got == want, f"task definition read {got!r}, expected {want!r}"

    ident, props = _read(cc, _ASG, group)
    got = (ident, _pick(props, "AutoScalingGroupName", "MinSize", "MaxSize", "DesiredCapacity",
                        "VPCZoneIdentifier"),
           _pick(props.get("LaunchTemplate") or {}, "LaunchTemplateId", "Version"))
    want = (group, {"AutoScalingGroupName": name, "MinSize": "0", "MaxSize": "0",
                    "DesiredCapacity": "0", "VPCZoneIdentifier": [subnet]},
            {"LaunchTemplateId": lt, "Version": "1"})
    assert got == want, f"auto scaling group read {got!r}, expected {want!r}"

    ident, props = _read(cc, _VPCES, vpces)
    got = (ident, _pick(props, "ServiceId", "NetworkLoadBalancerArns", "AcceptanceRequired"))
    want = (vpces, {"ServiceId": vpces, "NetworkLoadBalancerArns": [lb],
                    "AcceptanceRequired": True})
    assert got == want, f"endpoint service read {got!r}, expected {want!r}"

    def mask(text):
        return masked(text, acct, name, ids=(vpces,))

    # The ECS service's physical id is its ARN, one part of the compound primary identifier.
    refused = (
        "ValidationException",
        f"Identifier arn:{part}:ecs:{region}:<account>:service/<name>/<name> is not valid for "
        "identifier [/properties/ServiceArn, /properties/Cluster]",
        mask,
    )
    expect_error(lambda: cc.get_resource(TypeName=_SERVICE, Identifier=service), *refused)
    compound = f"{service}|{name}"
    ident, props = _read(cc, _SERVICE, compound)
    got = (ident, _pick(props, "ServiceArn", "ServiceName", "Cluster", "TaskDefinition",
                        "DesiredCount", "LaunchType"))
    want = (compound, {"ServiceArn": service, "ServiceName": name, "Cluster": name,
                       "TaskDefinition": taskdef, "DesiredCount": 0, "LaunchType": "FARGATE"})
    assert got == want, f"ECS service read by compound id {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "DELETE_COMPLETE", f"stack after delete reads {status!r}"

    tail = "(HandlerErrorCode: NotFound, RequestToken: <token>)"
    sdk = "Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)"
    elb_nf = f"Handler returned status FAILED: One or more {{}} not found " \
             f"(Service: ElasticLoadBalancingV2, {sdk} {tail}"
    _not_found(cc, mask, _LB, lb, f"{_LB} " + elb_nf.format("load balancers"))
    _not_found(cc, mask, _LISTENER, listener, f"{_LISTENER} " + elb_nf.format("listeners"))
    _not_found(cc, mask, _TG, tg, f"{_TG} " + elb_nf.format("target groups"))
    for type_name, identifier in ((_TASKDEF, taskdef), (_ASG, group), (_SERVICE, compound)):
        reported = mask(identifier.split("|")[0])
        _not_found(cc, mask, type_name, identifier,
                   f"{type_name} Handler returned status FAILED: Resource of type "
                   f"'{type_name}' with identifier '{reported}' was not found. {tail}")
    _not_found(cc, mask, _VPCES, vpces,
               f"{_VPCES} Handler returned status FAILED: The VpcEndpointService Id "
               f"'<id>' does not exist (Service: Ec2, {sdk} {tail}")
    # Identifier validation precedes the lookup, so the bare ARN is still refused as malformed.
    expect_error(lambda: cc.get_resource(TypeName=_SERVICE, Identifier=service), *refused)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
