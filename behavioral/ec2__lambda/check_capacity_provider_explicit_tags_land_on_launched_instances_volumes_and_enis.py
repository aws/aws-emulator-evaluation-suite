"""capacity-provider-explicit-tags-land-on-launched-instances-volumes-and-enis."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-explicit-tags-land-on-launched-instances-volumes-and-enis"
GROUP = "propagation"
SERVICES = ["ec2", "lambda"]

_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.8.0/22"
_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# What Lambda needs to launch, tag and describe the managed instances in the check's subnet.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow",
         "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {
             "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow",
         "Action": ["ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances", "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:image/*"],
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
    ],
}
_BASIC_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LIVE_STATES = ["pending", "running", "shutting-down", "stopping", "stopped"]
_TEARDOWN_S = 840.0


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _poll(read, done, timeout_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when ``timeout_s`` runs out."""
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


_SETTLING = ("role", "security group IDs are invalid", "subnet IDs are invalid")


def _retry_settling(call, timeout_s: float):
    """Run ``call`` until a just-created role, group and subnet are visible to Lambda: 10 tries."""
    deadline = time.monotonic() + timeout_s
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or not any(
                    hint in err["Message"] for hint in _SETTLING):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _gone(fn, *not_found: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _delete_network_piece(fn):
    """Delete a subnet, group or VPC, waiting out ENIs that are still detaching."""
    deadline = time.monotonic() + 300.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 45))


def _reap_log_group(logs, name: str, reads: int = 3, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _delete_role(iam, name: str, inline: str | None, managed: str | None) -> None:
    if inline:
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName=inline), "NoSuchEntity")
    if managed:
        _gone(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity")
    _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _live_instances(ec2, subnet_id: str) -> list:
    flt = [{"Name": "subnet-id", "Values": [subnet_id]},
           {"Name": "instance-state-name", "Values": _LIVE_STATES}]
    # Instances an AWS service operates are hidden from a plain describe in some accounts.
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=flt, IncludeManagedResources=True)
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _delete_provider_and_wait(lam, ec2, name: str, subnet_id: str) -> None:
    """Delete the provider once no version holds it, then wait for it and its instances to go."""
    deadline = time.monotonic() + _TEARDOWN_S
    for attempt in range(10):
        try:
            lam.delete_capacity_provider(CapacityProviderName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            if code != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 60))

    def provider_absent():
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
            return False
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise

    _poll(provider_absent, bool, max(5.0, deadline - time.monotonic()),
          f"capacity provider {name} deleted")
    _poll(lambda: [i["InstanceId"] for i in _live_instances(ec2, subnet_id)],
          lambda ids: ids == [], max(5.0, deadline - time.monotonic()),
          "every managed instance in the subnet terminated")


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return {'ok': True}\n")
    return buf.getvalue()


def _tag_map(resource: dict) -> dict:
    return {t["Key"]: t["Value"] for t in resource.get("Tags", resource.get("TagSet", []))}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "plane:control")
def run(ctx) -> None:
    """PropagateTags Explicit tags reach every EC2 instance, EBS volume and ENI Lambda launches for
    a published version, while the capacity provider's own Tags stay off those resources.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-tag-propagation.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    provider = ctx.unique_name("sim2real-xsvc-lmi-")
    fn_name = ctx.unique_name("sim2real-xsvc-lmi-fn-")
    marker = ctx.unique_name("prop-")
    explicit = {"sim2real": provider, "sim2real-propagated": marker, "CostCenter": "cc-0042"}
    own_tags = {"sim2real": provider, "sim2real-provider-only": marker}

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no available Availability Zone in this region"

    def ec2_tags(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": provider}]}]

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=ec2_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_network_piece(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=ec2_tags("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_network_piece(
        lambda: ec2.delete_subnet(SubnetId=subnet_id)))
    sg_id = ec2.create_security_group(
        GroupName=provider, Description="sim2real managed instances", VpcId=vpc_id,
        TagSpecifications=ec2_tags("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _delete_network_piece(
        lambda: ec2.delete_security_group(GroupId=sg_id)))

    operator_role = ctx.unique_name("sim2real-xsvc-lmi-op-")
    operator_arn = iam.create_role(
        RoleName=operator_role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": provider}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, operator_role, "operator", None))
    iam.put_role_policy(RoleName=operator_role, PolicyName="operator",
                        PolicyDocument=json.dumps(_OPERATOR_POLICY))
    exec_role = ctx.unique_name("sim2real-xsvc-lmi-exec-")
    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": provider}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, exec_role, None, _BASIC_EXEC_POLICY))
    iam.attach_role_policy(RoleName=exec_role, PolicyArn=_BASIC_EXEC_POLICY)

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/capacity-provider/{provider}"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    ctx.on_cleanup(lambda: _delete_provider_and_wait(lam, ec2, provider, subnet_id))
    _retry_settling(lambda: lam.create_capacity_provider(
        CapacityProviderName=provider,
        VpcConfig={"SubnetIds": [subnet_id], "SecurityGroupIds": [sg_id]},
        PermissionsConfig={"CapacityProviderOperatorRoleArn": operator_arn},
        InstanceRequirements={"Architectures": ["x86_64"]},
        CapacityProviderScalingConfig={"MaxVCpuCount": 16},
        PropagateTags={"Mode": "Explicit", "ExplicitTags": explicit},
        Tags=own_tags,
    ), _budget(ctx, 120.0))
    cp = _poll(lambda: lam.get_capacity_provider(CapacityProviderName=provider)["CapacityProvider"],
               lambda c: c["State"] in ("Active", "Failed"), _budget(ctx, 300.0),
               "capacity provider Active")
    assert cp["State"] == "Active", f"capacity provider settled in {cp['State']!r}"
    assert cp["PropagateTags"] == {"Mode": "Explicit", "ExplicitTags": explicit}, (
        f"GetCapacityProvider PropagateTags {cp.get('PropagateTags')!r}"
    )

    ctx.on_cleanup(lambda: _gone(lambda: lam.delete_function(FunctionName=fn_name),
                                 "ResourceNotFoundException"))
    _retry_settling(lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Role=exec_arn, Handler="app.handler",
        Code={"ZipFile": _handler_zip()}, MemorySize=2048, Architectures=["x86_64"],
        CapacityProviderConfig={"LambdaManagedInstancesCapacityProviderConfig": {
            "CapacityProviderArn": cp["CapacityProviderArn"]}},
        Tags={"sim2real": provider},
    ), _budget(ctx, 120.0))
    cfg = _poll(lambda: lam.get_function_configuration(FunctionName=fn_name),
                lambda c: c["State"] != "Pending", _budget(ctx, 300.0), "function created")
    assert cfg["State"] != "Failed", f"function settled Failed: {cfg.get('StateReason')!r}"

    version = lam.publish_version(FunctionName=fn_name)["Version"]
    assert version == "1", f"first published version is {version!r}"
    ver = _poll(lambda: lam.get_function_configuration(FunctionName=fn_name, Qualifier=version),
                lambda c: c["State"] in ("Active", "Failed"), _budget(ctx, 900.0),
                "published version Active")
    assert ver["State"] == "Active", f"version settled {ver['State']!r}: {ver.get('StateReason')!r}"

    # Located by placement, not by tag, so a resource that missed the tags is still found.
    instances = _poll(lambda: _live_instances(ec2, subnet_id), bool, _budget(ctx, 300.0),
                      "a managed instance in the provider's subnet")
    ids = sorted(i["InstanceId"] for i in instances)
    operators = {i["InstanceId"]: (i.get("Operator", {}).get("Managed"),
                                   i.get("Operator", {}).get("Principal")) for i in instances}
    assert set(operators.values()) == {(True, "scaler.lambda.amazonaws.com")}, (
        f"managed instance operators {operators!r}"
    )

    def tagged_view():
        found = _live_instances(ec2, subnet_id)
        vols = [v for p in ec2.get_paginator("describe_volumes").paginate(
            IncludeManagedResources=True, Filters=[{"Name": "attachment.instance-id", "Values": ids}]) for v in p["Volumes"]]
        enis = [n for p in ec2.get_paginator("describe_network_interfaces").paginate(
            IncludeManagedResources=True, Filters=[{"Name": "attachment.instance-id", "Values": ids}])
            for n in p["NetworkInterfaces"]]
        return {
            "instances": {i["InstanceId"]: _tag_map(i) for i in found if i["InstanceId"] in ids},
            "volumes": {v["VolumeId"]: _tag_map(v) for v in vols},
            "enis": {n["NetworkInterfaceId"]: _tag_map(n) for n in enis},
        }

    def carries_explicit(view):
        groups = view["instances"], view["volumes"], view["enis"]
        return all(groups) and all(
            all(t.get(k) == v for k, v in explicit.items()) for g in groups for t in g.values())

    view = _poll(tagged_view, carries_explicit, _budget(ctx, 180.0),
                 "explicit tags on every instance, volume and ENI")
    assert sorted(view["instances"]) == ids, (
        f"instances read back {sorted(view['instances'])!r}, expected {ids!r}"
    )
    attached = {i["InstanceId"]: {m["Ebs"]["VolumeId"] for m in i.get("BlockDeviceMappings", [])
                                  if "Ebs" in m} for i in instances}
    assert all(attached.values()) and set().union(*attached.values()) <= set(view["volumes"]), (
        f"instance root volumes {attached!r} not all among tagged volumes {sorted(view['volumes'])!r}"
    )
    leaked = {rid: t["sim2real-provider-only"] for g in view.values() for rid, t in g.items()
              if "sim2real-provider-only" in t}
    assert leaked == {}, f"capacity provider's own Tags reached managed resources: {leaked!r}"
    by_tag = sorted(i["InstanceId"] for p in ec2.get_paginator("describe_instances").paginate(
        IncludeManagedResources=True, Filters=[{"Name": "tag:sim2real-propagated", "Values": [marker]},
                 {"Name": "instance-state-name", "Values": _LIVE_STATES}])
        for r in p["Reservations"] for i in r["Instances"])
    assert by_tag == ids, f"tag filter on the propagated marker found {by_tag!r}, expected {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
