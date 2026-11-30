"""create-function-second-file-system-config-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-second-file-system-config-rejected"
GROUP = "configuration-validation"
SERVICES = ["lambda"]

EFS_WAIT_S = 600
FUNCTION_WAIT_S = 600
ROLE_WAIT_S = 120

_SOURCE = "def handler(event, context):\n    return {'mounted': True}\n"
_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window_s(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` nor than the runner's remaining time less 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(2.0, min(cap_s, left - 10.0))


def _until(ctx, read, ready, *, cap_s: float, what: str):
    """Poll ``read()`` until ``ready(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + _window_s(ctx, cap_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _code_and_message(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateFunction was accepted, answering {result.get('FunctionArn')!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _drop_mount_target(ctx, efs, fs_id: str, mt_id: str) -> None:
    """Delete the mount target, then wait until the file system has none left."""
    _teardown(lambda: efs.delete_mount_target(MountTargetId=mt_id), "MountTargetNotFound")()
    _until(ctx, lambda: efs.describe_mount_targets(FileSystemId=fs_id)["MountTargets"],
           lambda mts: not mts, cap_s=EFS_WAIT_S, what=f"removal of the mount targets of {fs_id}")


def _file_system(ctx, net) -> tuple[str, str]:
    """``(file system ARN, access point ARN)`` of a fresh mountable file system."""
    efs = ctx.client("efs")
    fs = efs.create_file_system(
        CreationToken=ctx.unique_name("sim2real-fsc-"), PerformanceMode="generalPurpose",
        Encrypted=False, Tags=[{"Key": "Name", "Value": ctx.unique_name("sim2real-fsc-")},
                               {"Key": "sim2real", "Value": CHECK}])
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_file_system(FileSystemId=fs_id),
                             "FileSystemNotFound"))
    _until(ctx, lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0],
           lambda f: f["LifeCycleState"] == "available", cap_s=EFS_WAIT_S,
           what=f"file system {fs_id} becoming available")
    mt_id = efs.create_mount_target(FileSystemId=fs_id, SubnetId=net.subnet_ids[0],
                                    SecurityGroups=[net.security_group_id])["MountTargetId"]
    ctx.on_cleanup(lambda: _drop_mount_target(ctx, efs, fs_id, mt_id))
    _until(ctx, lambda: efs.describe_mount_targets(MountTargetId=mt_id)["MountTargets"][0],
           lambda m: m["LifeCycleState"] == "available", cap_s=EFS_WAIT_S,
           what=f"mount target {mt_id} becoming available")
    ap = efs.create_access_point(
        ClientToken=ctx.unique_name("sim2real-fsc-ap-"), FileSystemId=fs_id,
        PosixUser={"Uid": 1500, "Gid": 1500},
        RootDirectory={"Path": "/shared",
                       "CreationInfo": {"OwnerUid": 1500, "OwnerGid": 1500, "Permissions": "755"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ap_id = ap["AccessPointId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_access_point(AccessPointId=ap_id),
                             "AccessPointNotFound"))
    _until(ctx, lambda: efs.describe_access_points(AccessPointId=ap_id)["AccessPoints"][0],
           lambda a: a["LifeCycleState"] == "available", cap_s=EFS_WAIT_S,
           what=f"access point {ap_id} becoming available")
    return fs["FileSystemArn"], ap["AccessPointArn"]


def _role(ctx, fs_arn: str) -> str:
    """A role allowed to manage the function's network interfaces and mount ``fs_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fsc-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_ASSUME,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces",
                        "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses",
                        "ec2:UnassignPrivateIpAddresses"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": ["elasticfilesystem:ClientMount"], "Resource": fs_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="mount", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="mount"),
                             "NoSuchEntity"))
    return arn


def _create_retrying_role(ctx, lam, spec: dict) -> dict:
    """CreateFunction, retrying only while the new role cannot yet be assumed or used."""
    deadline = time.monotonic() + _window_s(ctx, ROLE_WAIT_S)
    for attempt in range(10):
        try:
            return lam.create_function(**spec)
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "InvalidParameterValueException" and (
                "cannot be assumed" in err["Message"]
                or "does not have permissions" in err["Message"])
            if not settling or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("CreateFunction was neither accepted nor refused")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateFunction takes at most one FileSystemConfigs entry: a second entry is refused and no
    function exists, while the same function with one entry is created and reads it back.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CreateFunction.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-filesystem.html
    """
    net = ctx.network()
    lam = ctx.client("lambda")
    fs_arn, ap_arn = _file_system(ctx, net)
    role_arn = _role(ctx, fs_arn)
    base = {
        "Runtime": "python3.13", "Handler": "app.handler", "Role": role_arn,
        "Code": {"ZipFile": _package()}, "Timeout": 10, "MemorySize": 128,
        "VpcConfig": {"SubnetIds": [net.subnet_ids[0]],
                      "SecurityGroupIds": [net.security_group_id]},
        "Tags": {"sim2real": CHECK},
    }

    two = ctx.unique_name("sim2real-fsc-two-")
    entries = [{"Arn": ap_arn, "LocalMountPath": "/mnt/first"},
               {"Arn": ap_arn, "LocalMountPath": "/mnt/second"}]

    def create_two():
        answer = _create_retrying_role(ctx, lam, dict(base, FunctionName=two,
                                                      FileSystemConfigs=entries))
        ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=two),
                                 "ResourceNotFoundException"))
        return answer

    got = _code_and_message(create_two)
    assert got[0] == "ValidationException", f"two FileSystemConfigs entries answered {got!r}"
    assert got[1] == (
        "1 validation error detected: Value '[" + ", ".join(
            f"FileSystemConfig(arn={ap_arn}, localMountPath={e['LocalMountPath']}, "
            "s3FilesConfig=null)"
            for e in entries)
        + "]' at 'fileSystemConfigs' failed to satisfy constraint: Member must have length "
        "less than or equal to 1"
    ), f"two FileSystemConfigs entries answered the message {got[1]!r}"
    missing = _code_and_message(lambda: lam.get_function(FunctionName=two))
    assert missing[0] == "ResourceNotFoundException", (
        f"after the refusal GetFunction answered {missing!r}, expected ResourceNotFoundException"
    )

    one = ctx.unique_name("sim2real-fsc-one-")
    _create_retrying_role(ctx, lam, dict(base, FunctionName=one, FileSystemConfigs=entries[:1]))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=one),
                             "ResourceNotFoundException"))
    conf = _until(ctx, lambda: lam.get_function_configuration(FunctionName=one),
                  lambda c: c["State"] != "Pending", cap_s=FUNCTION_WAIT_S,
                  what=f"function {one} leaving Pending")
    assert conf["State"] == "Active", (
        f"the one-entry function is {conf['State']!r}: {conf.get('StateReasonCode')!r}"
    )
    assert conf["FileSystemConfigs"] == entries[:1], (
        f"the one-entry function reads back FileSystemConfigs {conf.get('FileSystemConfigs')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
