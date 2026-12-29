"""unqualified-invoke-of-managed-instances-function-runs-latest-published."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unqualified-invoke-of-managed-instances-function-runs-latest-published"
GROUP = "managed-instances"
SERVICES = ["lambda"]

_PUBLISHED = "$LATEST.PUBLISHED"
_PROVISION_WAIT_S = 900.0
_RELEASE_WAIT_S = 600.0

_SOURCE = (
    "BUILD = {build!r}\n"
    "def handler(event, context):\n"
    "    return {{'build': BUILD, 'version': context.function_version, 'tag': event.get('tag')}}\n"
)

_ARN_EC2 = "arn:{p}:ec2:*:*:{kind}/*"


def _operator_policy(partition: str) -> str:
    """The capacity-provider operator permissions the Lambda guide lists, scoped to EC2 and logs."""
    managed = {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}
    launched = [_ARN_EC2.format(p=partition, kind=k) for k in ("instance", "network-interface", "volume")]
    placement = [_ARN_EC2.format(p=partition, kind=k) for k in ("subnet", "security-group")]
    reads = ["AvailabilityZones", "CapacityReservations", "Instances", "InstanceStatus",
             "InstanceTypeOfferings", "InstanceTypes", "SecurityGroups", "Subnets",
             "VpcEncryptionControls"]
    group_arn = f"arn:{partition}:logs:*:*:log-group:*"
    statements = [
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags",
                                       "ec2:AttachNetworkInterface"],
         "Resource": launched, "Condition": managed},
        {"Effect": "Allow", "Action": [f"ec2:Describe{r}" for r in reads], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": placement},
        {"Effect": "Allow", "Action": ["ec2:RunInstances"],
         "Resource": [_ARN_EC2.format(p=partition, kind="image")],
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{group_arn}:log-stream:*"},
    ]
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _role_arn(ctx, name: str) -> str:
    return rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}"


def _bundle(build: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("lmi_app.py", date_time=(2024, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, _SOURCE.format(build=build))
    return out.getvalue()


def _sha(blob: bytes) -> str:
    return base64.b64encode(hashlib.sha256(blob).digest()).decode()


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
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until several reads in a row find it gone; a late flush recreates it."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 30.0))


def _poll(ctx, read, done, what: str, want_s: float):
    """Read until ``done`` holds for the value read; raise naming the last value otherwise."""
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r}")
        time.sleep(2)


def _gone(ctx, read, what: str, want_s: float) -> None:
    deadline = time.monotonic() + _cap(ctx, want_s)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable after its delete")
        time.sleep(2)


def _retry_code(code: str, call, attempts: int = 10):
    """Repeat ``call`` while it answers ``code``, the documented not-yet-ready refusal."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _drop_when_free(ctx, ec2, delete, filters: list, what: str, not_found: str) -> None:
    """Delete a subnet or group once the network interfaces placed in it are released."""
    _poll(ctx, lambda: ec2.describe_network_interfaces(Filters=filters)["NetworkInterfaces"],
          lambda enis: not enis, f"{what} still holds network interfaces", _RELEASE_WAIT_S)
    _teardown(delete, not_found)()


def _invoke(lam, fn: str, tag: str, **qualifier) -> tuple:
    r = lam.invoke(FunctionName=fn, Payload=json.dumps({"tag": tag}).encode(), **qualifier)
    return r["StatusCode"], r.get("FunctionError"), r["ExecutedVersion"], json.loads(r["Payload"].read())


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unqualified Invoke of a Managed Instances function runs $LATEST.PUBLISHED, not $LATEST:
    new code on $LATEST stays unserved until it is republished to $LATEST.PUBLISHED.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/lambda-managed-instances-version-publishing.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-lmipub-")
    tag_spec = [{"Key": "sim2real", "Value": CHECK}]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})

    operator = f"{label}-op"
    operator_arn = iam.create_role(RoleName=operator, AssumeRolePolicyDocument=trust,
                                   Tags=tag_spec)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=operator), "NoSuchEntity"))
    assert re.fullmatch(_role_arn(ctx, operator), operator_arn), f"CreateRole returned {operator_arn!r}"
    iam.put_role_policy(RoleName=operator, PolicyName="capacity-operator",
                        PolicyDocument=_operator_policy(operator_arn.split(":")[1]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=operator, PolicyName="capacity-operator"), "NoSuchEntity"))
    runner = f"{label}-ex"
    runner_arn = iam.create_role(RoleName=runner, AssumeRolePolicyDocument=trust,
                                 Tags=tag_spec)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=runner), "NoSuchEntity"))
    assert re.fullmatch(_role_arn(ctx, runner), runner_arn), f"CreateRole returned {runner_arn!r}"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region lists no available Availability Zone"
    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag_spec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned id {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.0.0/25", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_spec}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_when_free(
        ctx, ec2, lambda: ec2.delete_subnet(SubnetId=subnet),
        [{"Name": "subnet-id", "Values": [subnet]}], f"subnet {subnet}", "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned id {subnet!r}"
    group = ec2.create_security_group(
        VpcId=vpc, GroupName=f"{label}-sg", Description="sim2real managed instances, no ingress",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_spec}])["GroupId"]
    ctx.on_cleanup(lambda: _drop_when_free(
        ctx, ec2, lambda: ec2.delete_security_group(GroupId=group),
        [{"Name": "group-id", "Values": [group]}], f"group {group}", "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned id {group!r}"

    provider = f"{label}-cp"
    # The provider writes its system log here; the group outlives the provider's delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/capacity-provider/{provider}"))
    # A just-created operator role is refused with this code until IAM has propagated it.
    provider_arn = _retry_code("InvalidParameterValueException", lambda: lam.create_capacity_provider(
        CapacityProviderName=provider,
        VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [group]},
        PermissionsConfig={"CapacityProviderOperatorRoleArn": operator_arn},
        InstanceRequirements={"Architectures": ["x86_64"]},
        CapacityProviderScalingConfig={"MaxVCpuCount": 16},
        Tags={"sim2real": CHECK}))["CapacityProvider"]["CapacityProviderArn"]

    def drop_provider() -> None:
        # Refused with this code while a function version still runs on the provider.
        _retry_code("ResourceConflictException", _teardown(
            lambda: lam.delete_capacity_provider(CapacityProviderName=provider),
            "ResourceNotFoundException"))
        _gone(ctx, lambda: lam.get_capacity_provider(CapacityProviderName=provider),
              f"capacity provider {provider}", _RELEASE_WAIT_S)

    ctx.on_cleanup(drop_provider)
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{ctx.region}:{ctx.account}:capacity-provider:{re.escape(provider)}",
        provider_arn), f"CreateCapacityProvider returned ARN {provider_arn!r}"
    ready = _poll(ctx, lambda: lam.get_capacity_provider(
        CapacityProviderName=provider)["CapacityProvider"]["State"],
        lambda s: s in ("Active", "Failed"), "capacity provider never left Pending", 300.0)
    assert ready == "Active", f"the capacity provider settled at {ready!r}"

    first, second = _bundle("first"), _bundle("second")
    fn = f"{label}-fn"
    _retry_code("InvalidParameterValueException", lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=runner_arn, Handler="lmi_app.handler",
        Code={"ZipFile": first}, MemorySize=2048, Tags={"sim2real": CHECK},
        CapacityProviderConfig={"LambdaManagedInstancesCapacityProviderConfig": {
            "CapacityProviderArn": provider_arn}}))

    def drop_function() -> None:
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")()
        _gone(ctx, lambda: lam.get_function(FunctionName=fn), f"function {fn}", _RELEASE_WAIT_S)

    ctx.on_cleanup(drop_function)
    base = _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                 lambda c: c["State"] != "Pending" and c.get("LastUpdateStatus") != "InProgress",
                 "the new function never settled", 300.0)
    assert base["State"] == "ActiveNonInvocable", f"the unpublished function reads {base['State']!r}"

    def publish_and_settle(code_sha: str) -> dict:
        # The function refuses a publish with this code while an update is still applying.
        out = _retry_code("ResourceConflictException", lambda: lam.publish_version(
            FunctionName=fn, PublishTo="LATEST_PUBLISHED"))
        assert out["Version"] == _PUBLISHED, f"PublishTo LATEST_PUBLISHED made version {out['Version']!r}"
        return _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn, Qualifier=_PUBLISHED),
                     lambda c: c["CodeSha256"] == code_sha and c["State"] in ("Active", "Failed"),
                     f"{_PUBLISHED} never served the published code", _PROVISION_WAIT_S)

    live = publish_and_settle(_sha(first))
    assert live["State"] == "Active", f"{_PUBLISHED} settled at {live['State']!r}"

    want_first = (200, None, _PUBLISHED, {"build": "first", "version": _PUBLISHED, "tag": "a"})
    got = _invoke(lam, fn, "a")
    assert got == want_first, f"an unqualified invoke after the first publish answered {got!r}"
    named = _invoke(lam, fn, "a", Qualifier=_PUBLISHED)
    assert named == want_first, f"Qualifier={_PUBLISHED} answered {named!r}, unlike the unqualified call"

    lam.update_function_code(FunctionName=fn, ZipFile=second)
    staged = _poll(ctx, lambda: lam.get_function_configuration(FunctionName=fn),
                   lambda c: c.get("LastUpdateStatus") in ("Successful", "Failed"),
                   "the code update on $LATEST never finished", 300.0)
    assert (staged["LastUpdateStatus"], staged["CodeSha256"]) == ("Successful", _sha(second)), (
        f"$LATEST did not take the new code: {staged['LastUpdateStatus']!r}"
    )
    held = _invoke(lam, fn, "b")
    assert held == (200, None, _PUBLISHED, {"build": "first", "version": _PUBLISHED, "tag": "b"}), (
        f"with new code only on $LATEST, an unqualified invoke answered {held!r}"
    )

    moved = publish_and_settle(_sha(second))
    assert moved["State"] == "Active", f"the republished {_PUBLISHED} settled at {moved['State']!r}"
    # Environments of the earlier publish may keep serving while the new ones come up.
    old, new = ((200, None, _PUBLISHED, {"build": b, "version": _PUBLISHED, "tag": "c"})
                for b in ("first", "second"))
    deadline = time.monotonic() + _cap(ctx, _PROVISION_WAIT_S)
    pause = 2.0
    while True:
        after = _invoke(lam, fn, "c")
        assert after in (old, new), f"after republishing, an unqualified invoke answered {after!r}"
        if after == new:
            break
        assert time.monotonic() < deadline, "unqualified invokes never reached the republished code"
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
