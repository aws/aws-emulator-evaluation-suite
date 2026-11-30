"""update-function-configuration-nested-mount-path-rejected."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-configuration-nested-mount-path-rejected"
GROUP = "configuration-validation"
SERVICES = ["efs", "lambda"]

NESTED_PATH = "/mnt/share/inner"
FLAT_PATH = "/mnt/share.inner"
NFS_PORT = 2049
# Lambda releases a VPC function's network interface up to 20 minutes after the function is gone,
# using the function's execution role, so the role and groups outlive it until then.
ENI_RELEASE_WAIT_S = 1320
PROVISION_WAIT_S = 420

HANDLER = """\
import os


def handler(event, context):
    mount = event["mount"]
    target = os.path.join(mount, event["file"])
    with open(target, "w") as out:
        out.write(event["text"])
    with open(target) as back:
        text = back.read()
    return {"mounted": os.path.ismount(mount), "text": text, "entries": sorted(os.listdir(mount))}
"""

# Messages Lambda returns while a just-created role or its policies are still propagating.
ROLE_PROPAGATING = ("cannot be assumed by Lambda", "does not have permissions to call")


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mount_probe.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted_s: float, reserve_s: float = 10.0) -> float:
    """``wanted_s`` cut to the run's remaining time less ``reserve_s``, never below 5 s."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - reserve_s))


def _wait_for(ctx, read, done, *, wanted_s: float, what: str, reserve_s: float = 10.0):
    """Read until ``done(value)``; backs off from 2 s to 30 s and raises naming ``what``."""
    deadline = time.monotonic() + _cap(ctx, wanted_s, reserve_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _interfaces_in(ec2, group_id: str) -> list[str]:
    found = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [group_id]}])
    return [eni["NetworkInterfaceId"] for eni in found["NetworkInterfaces"]]


def _wait_interfaces_released(ctx, ec2, group_id: str, wanted_s: float, reserve_s: float) -> None:
    _wait_for(ctx, lambda: _interfaces_in(ec2, group_id), lambda enis: enis == [],
              wanted_s=wanted_s, reserve_s=reserve_s,
              what=f"network interfaces in {group_id} to be released")


def _delete_group_when_free(ctx, ec2, group_id: str) -> None:
    """Delete a security group once no network interface sits in it."""
    _wait_interfaces_released(ctx, ec2, group_id, 120, 0.0)
    _teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")()


def _security_group(ctx, ec2, vpc_id: str, label: str) -> str:
    name = ctx.unique_name(f"sim2real-mountpath-{label}-")
    group_id = ec2.create_security_group(
        GroupName=name, Description=f"sim2real {label} group", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK},
                                     {"Key": "Name", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group_when_free(ctx, ec2, gid))
    return group_id


def _role(ctx, iam, ec2, fn_group: str) -> tuple[str, str]:
    """An execution role for a VPC function; its deletion waits for the function's interface."""
    name = ctx.unique_name("sim2real-mountpath-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def delete_role() -> None:
        remaining = _interfaces_in(ec2, fn_group)
        if remaining:
            raise AssertionError(f"role {name} kept: interfaces {remaining!r} still need it")
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(delete_role)
    managed = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                             "NoSuchEntity"))
    return name, arn


def _grant_mount(ctx, iam, role_name: str, fs_arn: str) -> None:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": fs_arn,
        "Action": ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="efs-client", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name,
                                                            PolicyName="efs-client"),
                             "NoSuchEntity"))


def _file_system(ctx, efs, subnet: str, mt_group: str) -> tuple[str, str]:
    """A file system with one mount target; returns ``(file system id, file system arn)``."""
    fs = efs.create_file_system(CreationToken=ctx.unique_name("sim2real-mountpath-fs-"),
                                PerformanceMode="generalPurpose",
                                Tags=[{"Key": "sim2real", "Value": CHECK},
                                      {"Key": "Name", "Value": ctx.unique_name("sim2real-mp-")}])
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_file_system(FileSystemId=fs_id),
                             "FileSystemNotFound"))
    _wait_for(ctx, lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0][
        "LifeCycleState"], lambda s: s == "available", wanted_s=PROVISION_WAIT_S,
        what=f"file system {fs_id} available")
    mt_id = efs.create_mount_target(FileSystemId=fs_id, SubnetId=subnet,
                                    SecurityGroups=[mt_group])["MountTargetId"]

    def drop_mount_target() -> None:
        _teardown(lambda: efs.delete_mount_target(MountTargetId=mt_id), "MountTargetNotFound")()
        _wait_for(ctx, lambda: efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"],
                  lambda targets: targets == [], wanted_s=300, reserve_s=0.0,
                  what=f"mount targets of {fs_id} deleted")

    ctx.on_cleanup(drop_mount_target)
    _wait_for(ctx, lambda: efs.describe_mount_targets(MountTargetId=mt_id)["MountTargets"][0][
        "LifeCycleState"], lambda s: s == "available", wanted_s=PROVISION_WAIT_S,
        what=f"mount target {mt_id} available")
    return fs_id, fs["FileSystemArn"]


def _access_point(ctx, efs, fs_id: str) -> str:
    ap = efs.create_access_point(
        ClientToken=ctx.unique_name("sim2real-mp-ap-"), FileSystemId=fs_id,
        PosixUser={"Uid": 1200, "Gid": 1200},
        RootDirectory={"Path": "/probe-root", "CreationInfo": {
            "OwnerUid": 1200, "OwnerGid": 1200, "Permissions": "700"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ap_id = ap["AccessPointId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_access_point(AccessPointId=ap_id),
                             "AccessPointNotFound"))
    _wait_for(ctx, lambda: efs.describe_access_points(AccessPointId=ap_id)["AccessPoints"][0][
        "LifeCycleState"], lambda s: s == "available", wanted_s=120,
        what=f"access point {ap_id} available")
    return ap["AccessPointArn"]


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _gone(lam, name: str) -> bool:
    try:
        lam.get_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _retire_function(ctx, lam, name: str) -> None:
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    _wait_for(ctx, lambda: _gone(lam, name), bool, wanted_s=120, reserve_s=0.0,
              what=f"function {name} deleted")


def _vpc_function(ctx, lam, name: str, role_arn: str, subnet: str, fn_group: str) -> None:
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="mount_probe.handler", Code={"ZipFile": _zip_source(HANDLER)},
                MemorySize=128, Timeout=30, Tags={"sim2real": CHECK},
                VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [fn_group]})
            break
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or not any(m in message for m in ROLE_PROPAGATING) or attempt == 9
                    or _cap(ctx, pause + 30.0) <= pause + 5.0):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda: _retire_function(ctx, lam, name))
    _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s in ("Active", "Failed"), wanted_s=PROVISION_WAIT_S,
              what=f"function {name} out of Pending")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole")
def run(ctx) -> None:
    """UpdateFunctionConfiguration refuses a LocalMountPath with a nested directory under /mnt/ and
    leaves the function unchanged, while the same name joined by a dot is stored and the function
    reads back through it what it wrote to the file system.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_FileSystemConfig.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-filesystem.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html
    """
    lam = ctx.client("lambda")
    efs = ctx.client("efs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    net = ctx.network()
    subnet = net.subnet_ids[0]

    fn_group = _security_group(ctx, ec2, net.vpc_id, "fn")
    mt_group = _security_group(ctx, ec2, net.vpc_id, "mt")
    ec2.authorize_security_group_ingress(GroupId=mt_group, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": NFS_PORT, "ToPort": NFS_PORT,
        "UserIdGroupPairs": [{"GroupId": fn_group}]}])
    role_name, role_arn = _role(ctx, iam, ec2, fn_group)
    ctx.on_cleanup(lambda: _wait_interfaces_released(ctx, ec2, fn_group, ENI_RELEASE_WAIT_S, 0.0))
    fs_id, fs_arn = _file_system(ctx, efs, subnet, mt_group)
    _grant_mount(ctx, iam, role_name, fs_arn)
    ap_arn = _access_point(ctx, efs, fs_id)

    name = ctx.unique_name("sim2real-mountpath-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _vpc_function(ctx, lam, name, role_arn, subnet, fn_group)
    before = lam.get_function_configuration(FunctionName=name)
    assert before["State"] == "Active", f"function did not become Active: {before['State']!r}"

    code, message = _refusal(lambda: lam.update_function_configuration(
        FunctionName=name,
        FileSystemConfigs=[{"Arn": ap_arn, "LocalMountPath": NESTED_PATH}]))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{NESTED_PATH}' at "
        "'fileSystemConfigs.1.member.localMountPath' failed to satisfy constraint: Member must "
        "satisfy regular expression pattern: /mnt/[a-zA-Z0-9-_.]+",
    )
    assert (code, message) == expected, f"nested mount path: expected {expected!r}, got {(code, message)!r}"
    after_refusal = lam.get_function_configuration(FunctionName=name)
    assert after_refusal.get("FileSystemConfigs", []) == [], (
        f"a refused update must store no file system, got {after_refusal.get('FileSystemConfigs')!r}"
    )
    assert after_refusal["RevisionId"] == before["RevisionId"], (
        f"a refused update must not advance the revision: {before['RevisionId']!r} -> "
        f"{after_refusal['RevisionId']!r}"
    )

    lam.update_function_configuration(
        FunctionName=name, RevisionId=before["RevisionId"],
        FileSystemConfigs=[{"Arn": ap_arn, "LocalMountPath": FLAT_PATH}])
    stored = _wait_for(ctx, lambda: lam.get_function_configuration(FunctionName=name),
                       lambda c: c.get("LastUpdateStatus") in ("Successful", "Failed"),
                       wanted_s=PROVISION_WAIT_S, what=f"update of {name} to settle")
    assert stored["LastUpdateStatus"] == "Successful", (
        f"the flat mount path update ended {stored['LastUpdateStatus']!r}: "
        f"{stored.get('LastUpdateStatusReason')!r}"
    )
    assert stored["FileSystemConfigs"] == [{"Arn": ap_arn, "LocalMountPath": FLAT_PATH}], (
        f"stored FileSystemConfigs: {stored['FileSystemConfigs']!r}"
    )

    text = f"written through {FLAT_PATH} by {name}"
    answer = lam.invoke(FunctionName=name, Payload=json.dumps(
        {"mount": FLAT_PATH, "file": "probe.txt", "text": text}).encode())
    payload = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"the mount probe raised: {payload!r}"
    assert payload == {"mounted": True, "text": text, "entries": ["probe.txt"]}, (
        f"the function should see its own file on a mounted {FLAT_PATH}, got {payload!r}"
    )

    # Release the function's network interface while the role it needs still exists.
    _retire_function(ctx, lam, name)
    _wait_interfaces_released(ctx, ec2, fn_group, ENI_RELEASE_WAIT_S, 240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
