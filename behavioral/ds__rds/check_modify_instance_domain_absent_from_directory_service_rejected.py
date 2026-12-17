"""modify-instance-domain-absent-from-directory-service-rejected."""
from __future__ import annotations

import json
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-domain-absent-from-directory-service-rejected"
GROUP = "kerberos-domain"
SERVICES = ["ds", "rds"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_ROLE_REFUSAL = (
    "IAM role provided is not valid, please check that the role exists and has the correct policies"
)
_DS_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ds:DescribeDirectories",
                "ds:AuthorizeApplication",
                "ds:UnauthorizeApplication",
                "ds:GetAuthorizedApplicationDetails",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30))


def _directory_ids(ds) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        page = ds.describe_directories(**({"NextToken": token} if token else {}))
        ids.update(d["DirectoryId"] for d in page["DirectoryDescriptions"])
        token = page.get("NextToken")
        if not token:
            return ids


def _directory_role(ctx, iam) -> str:
    """A role Directory Service for RDS may assume, with the directory calls RDS makes."""
    name = ctx.unique_name("sim2real-rdsdomain-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "directoryservice.rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="directory", PolicyDocument=json.dumps(_DS_ACCESS))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="directory"), "NoSuchEntity")
    )
    return name


def _subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-rdsdomain-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real kerberos domain subnets",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[_TAG],
    )

    def drop() -> None:
        # The group is in use until its instance has finished deleting.
        pause = 2.0
        for _ in range(10):
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault":
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
        raise AssertionError(f"subnet group {name} stayed in use")

    ctx.on_cleanup(drop)
    return name


def _describe(rds, instance_id: str) -> dict:
    return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]


def _wait_available(ctx, rds, instance_id: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 1500)
    pause = 2.0
    while True:
        instance = _describe(rds, instance_id)
        if instance["DBInstanceStatus"] == "available":
            return instance
        if time.monotonic() > deadline:
            raise AssertionError(
                f"instance never became available; status {instance['DBInstanceStatus']!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_instance(ctx, rds, instance_id: str) -> None:
    """Delete the instance and return once a describe no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 1500)
    pause = 2.0
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    pause = 2.0
    while True:
        try:
            _describe(rds, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBInstanceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance {instance_id} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _modify_past_role(rds, instance_id: str, directory_id: str, role: str) -> tuple[str, str]:
    """The refusal once the role passes validation; retried only while a new role propagates."""

    def attempt() -> tuple[str, str]:
        return _refused(
            lambda: rds.modify_db_instance(
                DBInstanceIdentifier=instance_id,
                Domain=directory_id,
                DomainIAMRoleName=role,
                ApplyImmediately=True,
            )
        )

    pause = 2.0
    for _ in range(7):
        got = attempt()
        if got != ("InvalidParameterCombination", _ROLE_REFUSAL):
            return got
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return attempt()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBInstance accepts Domain none on an instance outside any domain, and refuses a Domain
    Directory Service does not hold, leaving the PostgreSQL instance available and unjoined.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/postgresql-kerberos-setting-up.html
    """
    ds = ctx.client("ds")
    iam = ctx.client("iam")
    rds = ctx.client("rds")

    instance_id = ctx.unique_name("sim2real-rdsdomain-")
    directory_id = "d-" + instance_id[-10:]
    assert directory_id not in _directory_ids(ds), "the made-up directory id names a directory"

    role = _directory_role(ctx, iam)
    subnets = _subnet_group(ctx, rds)
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        Engine="postgres",
        DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20,
        MasterUsername="domainowner",
        MasterUserPassword=password,
        DBSubnetGroupName=subnets,
        PubliclyAccessible=False,
        MultiAZ=False,
        BackupRetentionPeriod=0,
        Tags=[_TAG],
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, instance_id))
    created = _wait_available(ctx, rds, instance_id)
    assert created["DomainMemberships"] == [], (
        f"a new instance reports domain memberships {created['DomainMemberships']!r}"
    )

    # Positive control: Domain none on an unjoined instance is accepted and joins nothing.
    rds.modify_db_instance(DBInstanceIdentifier=instance_id, Domain="none", ApplyImmediately=True)
    control = _wait_available(ctx, rds, instance_id)
    assert control["DomainMemberships"] == [], (
        f"Domain none gave memberships {control['DomainMemberships']!r}"
    )

    code, message = _modify_past_role(rds, instance_id, directory_id, role)
    assert (code, message) == ("DomainNotFoundFault", f"Requested domain {directory_id} does not exist"), (
        f"Domain Directory Service does not hold gave {code!r}: {message!r}"
    )
    after = _describe(rds, instance_id)
    assert after["DomainMemberships"] == [], (
        f"the refused modify left memberships {after['DomainMemberships']!r}"
    )
    assert after["DBInstanceStatus"] == "available", (
        f"the refused modify moved the instance to {after['DBInstanceStatus']!r}"
    )
    pending = after.get("PendingModifiedValues", {})
    assert "Domain" not in json.dumps(pending), f"the refused modify left pending values {pending!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
