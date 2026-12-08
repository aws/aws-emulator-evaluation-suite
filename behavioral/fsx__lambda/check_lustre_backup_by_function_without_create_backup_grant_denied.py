"""lustre-backup-by-function-without-create-backup-grant-denied."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lustre-backup-by-function-without-create-backup-grant-denied"
GROUP = "backup-manager"
SERVICES = ["fsx", "lambda"]

_BACKUP_ID = re.compile(r"backup-[0-9a-f]{8,}")

_HANDLER = '''
import boto3
from botocore.exceptions import ClientError

fsx = boto3.client("fsx")


def handler(event, context):
    try:
        made = fsx.create_backup(
            FileSystemId=event["file_system_id"],
            ClientRequestToken=event["request_token"],
            Tags=[{"Key": "sim2real", "Value": event["label"]},
                  {"Key": "made-by", "Value": "backup-manager"}],
        )["Backup"]
    except ClientError as exc:
        return {"error_code": exc.response["Error"]["Code"],
                "error_message": exc.response["Error"].get("Message", "")}
    return {"backup_id": made["BackupId"], "type": made["Type"],
            "file_system_id": made["FileSystem"]["FileSystemId"]}
'''


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("manager.py", _HANDLER)
    return out.getvalue()


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _drop_network(ec2, op: str, **kw) -> None:
    """Delete one network piece, waiting out interfaces that are still being released."""
    for attempt in range(8):
        try:
            getattr(ec2, op)(**kw)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith("NotFound"):
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _wait_budget(ctx, cap_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(60.0, min(cap_s, left - reserve_s))


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raises naming the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _gone(read, not_found: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return True
        raise
    return False


def _delete_backup(fsx, backup_id: str, budget_s: float) -> None:
    try:
        fsx.delete_backup(BackupId=backup_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "BackupNotFound":
            raise
    _until(lambda: _gone(lambda: fsx.describe_backups(BackupIds=[backup_id]), "BackupNotFound"),
           bool, f"backup {backup_id} deleted", budget_s)


def _delete_file_system(fsx, fs_id: str, budget_s: float) -> None:
    """Delete the file system with no final backup and read until it is gone."""
    try:
        fsx.delete_file_system(FileSystemId=fs_id,
                               LustreConfiguration={"SkipFinalBackup": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "FileSystemNotFound":
            raise
    _until(lambda: _gone(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id]),
                         "FileSystemNotFound"),
           bool, f"file system {fs_id} deleted", budget_s)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A backup manager function whose role lacks fsx:CreateBackup is denied and no backup exists;
    once granted, the same request backs up the persistent Lustre file system, tagged as asked.

    Reference: https://docs.aws.amazon.com/fsx/latest/LustreGuide/using-backups-fsx.html
    Reference: https://docs.aws.amazon.com/fsx/latest/APIReference/API_CreateBackup.html
    """
    ec2 = ctx.client("ec2")
    fsx = ctx.client("fsx")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    label = [{"Key": "sim2real", "Value": CHECK}]

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": label}]

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "no Availability Zone in the region is available"
    vpc = ec2.create_vpc(CidrBlock="10.47.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_vpc", VpcId=vpc))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.47.20.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_subnet", SubnetId=subnet))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-lustre-"), Description="sim2real lustre peers",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _drop_network(ec2, "delete_security_group", GroupId=sg))
    # Lustre servers talk to each other on 988 and 1018-1023, only inside this group.
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 988, "ToPort": 988, "UserIdGroupPairs": [{"GroupId": sg}]},
        {"IpProtocol": "tcp", "FromPort": 1018, "ToPort": 1023,
         "UserIdGroupPairs": [{"GroupId": sg}]},
    ])

    role = ctx.unique_name("sim2real-xsvc-bkmgr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fs = fsx.create_file_system(
        FileSystemType="LUSTRE", StorageCapacity=1200, StorageType="SSD", SubnetIds=[subnet],
        SecurityGroupIds=[sg], FileSystemTypeVersion="2.15",
        LustreConfiguration={"DeploymentType": "PERSISTENT_2", "PerUnitStorageThroughput": 125},
        Tags=[*label, {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-lustre-")}],
    )["FileSystem"]
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(lambda: _delete_file_system(fsx, fs_id, 60.0))

    fn = ctx.unique_name("sim2real-xsvc-bkmgr-")
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=fn, Runtime="python3.13", Role=role_arn,
                                Handler="manager.handler", Code={"ZipFile": _package()},
                                Timeout=60, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # Lambda can assume a just-created role only a few seconds later.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    def invoke(payload: dict) -> dict:
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(payload).encode())
        body = json.loads(resp["Payload"].read())
        assert "FunctionError" not in resp, f"the backup manager raised: {body!r}"
        return body

    event = {"file_system_id": fs_id, "request_token": ctx.unique_name("bk"), "label": CHECK}
    denied = invoke(event)
    assert denied.get("error_code") == "AccessDeniedException", (
        f"a role without fsx:CreateBackup answered code {denied.get('error_code')!r}")
    reason = denied.get("error_message", "")
    assert "fsx:CreateBackup" in reason and f"assumed-role/{role}/{fn}" in reason, (
        "the denial names neither the fsx:CreateBackup action nor the function's role session")
    none_yet = [b["BackupId"] for page in fsx.get_paginator("describe_backups").paginate(
        Filters=[{"Name": "file-system-id", "Values": [fs_id]}]) for b in page["Backups"]]
    assert none_yet == [], f"the denied request left {len(none_yet)} backup(s)"

    iam.put_role_policy(RoleName=role, PolicyName="back-up-one-file-system",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": ["fsx:CreateBackup", "fsx:TagResource"],
                            "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="back-up-one-file-system"),
        "NoSuchEntity"))

    ready = _until(lambda: fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"][0],
                   lambda f: f["Lifecycle"] != "CREATING",
                   "file system out of CREATING", _wait_budget(ctx, 1500.0, 900.0))
    assert ready["Lifecycle"] == "AVAILABLE", f"the file system ended {ready['Lifecycle']!r}"

    out = {}
    for attempt in range(8):
        out = invoke(event)
        # The new inline policy reaches FSx eventually; only its denial is waited out.
        if out.get("error_code") != "AccessDeniedException" or attempt == 7:
            break
        time.sleep(min(2 ** attempt, 20))
    assert "error_code" not in out, f"the granted backup manager was refused: {out!r}"
    backup_id = out["backup_id"]
    assert _BACKUP_ID.fullmatch(backup_id), f"the function returned a backup id shaped {len(backup_id)} chars"
    ctx.on_cleanup(lambda: _delete_backup(fsx, backup_id, 60.0))
    assert (out["type"], out["file_system_id"]) == ("USER_INITIATED", fs_id), (
        f"the function saw backup type {out['type']!r} on {'its' if out['file_system_id'] == fs_id else 'another'} file system")

    backup = _until(lambda: fsx.describe_backups(BackupIds=[backup_id])["Backups"][0],
                    lambda b: b["Lifecycle"] not in ("CREATING", "PENDING", "TRANSFERRING"),
                    "backup settled", _wait_budget(ctx, 1200.0, 700.0))
    assert backup["Lifecycle"] == "AVAILABLE", f"the backup ended {backup['Lifecycle']!r}"
    assert backup["Type"] == "USER_INITIATED", f"the backup type is {backup['Type']!r}"
    assert backup["FileSystem"]["FileSystemId"] == fs_id, "the backup names another file system"
    assert backup["FileSystem"]["FileSystemType"] == "LUSTRE", (
        f"the backup's file system type is {backup['FileSystem']['FileSystemType']!r}")
    assert backup["FileSystem"]["LustreConfiguration"]["DeploymentType"] == "PERSISTENT_2", (
        f"the backup recorded deployment {backup['FileSystem']['LustreConfiguration']!r}")
    tagged = {t["Key"]: t["Value"] for t in backup.get("Tags", [])}
    assert tagged.get("made-by") == "backup-manager" and tagged.get("sim2real") == CHECK, (
        f"the backup carries tags {sorted(tagged)!r}")

    listed = [b["BackupId"] for page in fsx.get_paginator("describe_backups").paginate(
        Filters=[{"Name": "file-system-id", "Values": [fs_id]}]) for b in page["Backups"]]
    assert listed == [backup_id], f"the file system lists {len(listed)} backup(s)"

    # Repeating the same request token returns the same backup rather than a second one.
    repeat = invoke(event)
    assert repeat.get("backup_id") == backup_id, "a repeated request token started a second backup"
    relisted = [b["BackupId"] for page in fsx.get_paginator("describe_backups").paginate(
        Filters=[{"Name": "file-system-id", "Values": [fs_id]}]) for b in page["Backups"]]
    assert relisted == [backup_id], (
        f"after the repeated request token the file system lists {len(relisted)} backup(s)")

    # Backup and file system go inside the body's budget, so the network outlives them.
    _delete_backup(fsx, backup_id, _wait_budget(ctx, 600.0, 400.0))
    _delete_file_system(fsx, fs_id, _wait_budget(ctx, 1200.0, 60.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
