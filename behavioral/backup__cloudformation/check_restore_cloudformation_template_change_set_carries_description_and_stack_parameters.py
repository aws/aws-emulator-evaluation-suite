"""restore-cloudformation-template-change-set-carries-description-and-stack-parameters."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-cloudformation-template-change-set-carries-description-and-stack-parameters"
GROUP = "cloudformation-restore"
SERVICES = ["backup", "cloudformation"]

_TAG = {"Key": "sim2real", "Value": "cfn-restore-optional-metadata"}
_BACKUP_POLICY = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
_JOB_DONE = ("COMPLETED", "ABORTED", "FAILED", "EXPIRED", "PARTIAL")
_RESTORE_DONE = ("COMPLETED", "ABORTED", "FAILED")
_TEMPLATE = {
    "Parameters": {"Flavour": {"Type": "String", "Default": "original-flavour"}},
    "Resources": {
        "Marker": {
            "Type": "AWS::SSM::Parameter",
            "Properties": {"Type": "String", "Value": {"Ref": "Flavour"}},
        }
    },
}


def _wait_s(ctx, cap_s):
    """A poll deadline: cap_s, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _until(ctx, what, read, done, cap_s):
    """Read until done(value) holds; raise naming the last value when the deadline passes."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {cap_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _ignore(codes, fn):
    """Run a teardown call; only the listed not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _stack_gone(cfn, ref):
    """Delete a stack by name or id and wait for DELETE_COMPLETE."""
    try:
        stack_id = cfn.describe_stacks(StackName=ref)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 240
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _vault_points(backup, vault):
    pages = backup.get_paginator("list_recovery_points_by_backup_vault").paginate(
        BackupVaultName=vault
    )
    return [p for page in pages for p in page["RecoveryPoints"]]


def _empty_vault_then_delete(backup, vault):
    """Delete every recovery point in the check's own vault, wait until none lists, drop the vault."""
    try:
        points = _vault_points(backup, vault)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    # A parent recovery point is refused deletion while it still has children: children go first.
    for children_first in (True, False):
        for point in points:
            if bool(point.get("ParentRecoveryPointArn")) == children_first and point["Status"] != "DELETING":
                _ignore(
                    ("ResourceNotFoundException",),
                    lambda arn=point["RecoveryPointArn"]: backup.delete_recovery_point(
                        BackupVaultName=vault, RecoveryPointArn=arn
                    ),
                )
        deadline = time.monotonic() + 600
        points = _vault_points(backup, vault)
        while any(bool(p.get("ParentRecoveryPointArn")) or not children_first for p in points):
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(points)} recovery point(s) still listed in {vault!r} after 600s")
            time.sleep(2)
            points = _vault_points(backup, vault)
    _ignore(("ResourceNotFoundException",), lambda: backup.delete_backup_vault(BackupVaultName=vault))


def _drop_role(iam, role):
    _ignore(("NoSuchEntity",), lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BACKUP_POLICY))
    _ignore(("NoSuchEntity",), lambda: iam.delete_role_policy(RoleName=role, PolicyName="restore-change-set"))
    _ignore(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role))


def _backup_role(ctx, iam, role):
    """A role AWS Backup assumes to back up a stack and open the restore change set."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "backup.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BACKUP_POLICY)
    restore = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["cloudformation:CreateChangeSet", "cloudformation:DescribeChangeSet",
                       "cloudformation:TagResource", "cloudformation:UntagResource"],
            "Resource": f"arn:*:cloudformation:{ctx.region}:{ctx.account}:*/*/*",
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="restore-change-set", PolicyDocument=json.dumps(restore))
    return arn


def _start_backup(ctx, backup, vault, stack_id, role_arn):
    """StartBackupJob, retrying only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return backup.start_backup_job(
                BackupVaultName=vault, ResourceArn=stack_id, IamRoleArn=role_arn
            )["BackupJobId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidParameterValueException" or "role" not in exc.response["Error"]["Message"].lower():
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))  # IAM propagation has no readable state
    raise AssertionError("the backup role never became assumable for StartBackupJob")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSBackupServiceRolePolicyForBackup")
def run(ctx) -> None:
    """Restoring a stack backup with ChangeSetDescription and StackParameters opens a change set on the
    named new stack whose description and parameter value are the ones passed, not the backup's.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/restore-application-stacks.html
    """
    cfn = ctx.client("cloudformation")
    backup = ctx.client("backup")
    iam = ctx.client("iam")

    role_arn = _backup_role(ctx, iam, ctx.unique_name("sim2real-xsvc-cfnrs-"))
    vault = ctx.unique_name("sim2real-xsvc-cfnrs-")
    backup.create_backup_vault(BackupVaultName=vault, BackupVaultTags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(lambda: _empty_vault_then_delete(backup, vault))

    source = ctx.unique_name("sim2real-xsvc-cfnrs-src-")
    ctx.on_cleanup(lambda: _stack_gone(cfn, source))
    stack_id = cfn.create_stack(StackName=source, TemplateBody=json.dumps(_TEMPLATE), Tags=[_TAG])["StackId"]
    created = _until(ctx, "source stack create", lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
                     lambda s: not s.endswith("_IN_PROGRESS"), 300)
    assert created == "CREATE_COMPLETE", f"source stack ended at {created!r}"

    job_id = _start_backup(ctx, backup, vault, stack_id, role_arn)
    job = _until(ctx, "stack backup job", lambda: backup.describe_backup_job(BackupJobId=job_id),
                 lambda j: j["State"] in _JOB_DONE, 1200)
    assert job["State"] == "COMPLETED", f"backup job ended {job['State']!r}: {job.get('StatusMessage')!r}"
    parent = job["RecoveryPointArn"]

    children = _until(
        ctx, "nested recovery points",
        lambda: [p for p in _vault_points(backup, vault) if p.get("ParentRecoveryPointArn") == parent],
        lambda ps: any(p["ResourceType"] == "CloudFormation" for p in ps), 120,
    )
    template_point = next(p["RecoveryPointArn"] for p in children if p["ResourceType"] == "CloudFormation")

    saved = backup.get_recovery_point_restore_metadata(
        BackupVaultName=vault, RecoveryPointArn=template_point
    )["RestoreMetadata"]
    assert "StackParameters" in saved, f"restore metadata held no StackParameters; keys {sorted(saved)!r}"
    saved_params = json.loads(saved["StackParameters"])
    assert saved_params == {"Flavour": "original-flavour"}, f"the backup captured parameters {saved_params!r}"

    restored = ctx.unique_name("sim2real-xsvc-cfnrs-dst-")
    change_set = ctx.unique_name("sim2real-cs-")
    description = f"restored copy of {source}"
    ctx.on_cleanup(lambda: _stack_gone(cfn, restored))
    restore_id = backup.start_restore_job(
        RecoveryPointArn=template_point,
        IamRoleArn=role_arn,
        ResourceType="CloudFormation",
        Metadata={
            "StackName": restored,
            "ChangeSetName": change_set,
            "ChangeSetDescription": description,
            "StackParameters": json.dumps({"Flavour": "restored-flavour"}),
        },
    )["RestoreJobId"]
    rjob = _until(ctx, "restore job", lambda: backup.describe_restore_job(RestoreJobId=restore_id),
                  lambda j: j["Status"] in _RESTORE_DONE, 600)
    assert rjob["Status"] == "COMPLETED", f"restore job ended {rjob['Status']!r}: {rjob.get('StatusMessage')!r}"

    cs = _until(ctx, "restore change set",
                lambda: cfn.describe_change_set(StackName=restored, ChangeSetName=change_set),
                lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), 120)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set status {cs['Status']!r}"
    assert cs["Description"] == description, f"change set description {cs.get('Description')!r}"
    got = {p["ParameterKey"]: p["ParameterValue"] for p in cs.get("Parameters", [])}
    assert got == {"Flavour": "restored-flavour"}, f"change set parameters {got!r}"
    adds = sorted((c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"]) for c in cs["Changes"])
    assert adds == [("Marker", "Add")], f"change set changes {adds!r}"

    new_stack = cfn.describe_stacks(StackName=restored)["Stacks"][0]
    assert new_stack["StackId"] == cs["StackId"], "the change set belongs to another stack than the one named"
    assert new_stack["StackId"] != stack_id, "the restore reused the source stack instead of a new one"
    src_params = {p["ParameterKey"]: p["ParameterValue"]
                  for p in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Parameters"]}
    assert src_params == {"Flavour": "original-flavour"}, f"source stack parameters changed to {src_params!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
