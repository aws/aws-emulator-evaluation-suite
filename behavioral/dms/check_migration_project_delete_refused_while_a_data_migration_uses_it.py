"""migration-project-delete-refused-while-a-data-migration-uses-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "migration-project-delete-refused-while-a-data-migration-uses-it"
GROUP = "homogeneous-migration"
SERVICES = ["dms"]

# DMS looks this role up by its fixed name before it manages subnets in a VPC.
_VPC_ROLE = "dms-vpc-role"
_VPC_ROLE_POLICY = "AmazonDMSVPCManagementRole"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "dms.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _vpc_role_policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonDMSVPCManagementRole policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Statement1",
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateNetworkInterface",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeDhcpOptions",
                    "ec2:DescribeInternetGateways",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcs",
                    "ec2:ModifyNetworkInterfaceAttribute"
                ],
                "Resource": "*"
            }
        ]
    })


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _dms_arn(ctx, arn: str, kind: str) -> str:
    """``arn`` after asserting it is a DMS ``kind`` ARN in this check's Region and account."""
    shape = rf"arn:aws[a-z-]*:dms:{re.escape(ctx.region)}:{ctx.account}:{kind}:[A-Za-z0-9-]+"
    assert re.fullmatch(shape, arn), f"expected a {kind} ARN of shape {shape}, got {arn!r}"
    return arn


def _wait_gone(read, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` until it raises ResourceNotFoundFault; raise if it never does."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} was still readable {budget_s}s after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _vpc_role(ctx, iam) -> None:
    """Ensure the role DMS resolves by its fixed name to manage VPC subnets exists.

    The name is fixed, so the role is one per account and shared by every concurrent DMS run:
    a create that loses a race is adoption, and the role is deliberately never deleted here.
    """
    try:
        iam.get_role(RoleName=_VPC_ROLE)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.create_role(RoleName=_VPC_ROLE, AssumeRolePolicyDocument=json.dumps(_TRUST))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
        return
    iam.put_role_policy(RoleName=_VPC_ROLE, PolicyName=_VPC_ROLE_POLICY,
                        PolicyDocument=_vpc_role_policy_document(ctx))


def _secret_access(ctx, iam, sm, tag) -> tuple[str, str]:
    """A secret holding database credentials and a role DMS assumes to read it."""
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-dms-cred-"),
        SecretString=json.dumps({"username": "migrator", "password": "not-a-real-password-1"}),
        Tags=tag,
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    secret_shape = (
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        r"sim2real-behav-dms-cred-[A-Za-z0-9-]+"
    )
    assert re.fullmatch(secret_shape, secret_arn), (
        f"expected a secret ARN of shape {secret_shape}, got {secret_arn!r}"
    )
    role = ctx.unique_name("sim2real-behav-dms-sm-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {
                    "Service": [
                        "schema-conversion.dms.amazonaws.com",
                        "dms-data-migrations.amazonaws.com",
                        f"dms.{ctx.region}.amazonaws.com",
                    ]
                },
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_secret = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                "Resource": secret_arn,
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeVpcPeeringConnections",
                    "ec2:DescribeVpcs",
                    "ec2:DescribePrefixLists",
                    "logs:DescribeLogGroups",
                ],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-secret", PolicyDocument=json.dumps(read_secret))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-secret"),
            "NoSuchEntity",
        )
    )
    return secret_arn, role_arn


def _subnet_group(dms, name: str, subnets: list[str]) -> None:
    """Create the subnet group, retrying while a fresh VPC role is still propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            dms.create_replication_subnet_group(
                ReplicationSubnetGroupIdentifier=name,
                ReplicationSubnetGroupDescription="schema conversion subnets",
                SubnetIds=subnets,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _create_project(dms, **params) -> dict:
    """Create the migration project, retrying while its fresh secret-access role propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return dms.create_migration_project(**params)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable: the create loop returns or raises")


def _create_migration(dms, **params) -> dict:
    """Create the data migration, retrying while its fresh service role's grants propagate."""
    delay = 2.0
    for attempt in range(10):
        try:
            return dms.create_data_migration(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidParameterValueException" and err[
                "Message"
            ].startswith("Access denied when trying to access your VPC")
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable: the create loop returns or raises")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A migration project that a data migration belongs to cannot be deleted; once the data
    migration is deleted, the same delete succeeds, the project stops resolving, and deleting
    either the project or the data migration again is refused as not found.

    Reference: https://docs.aws.amazon.com/dms/latest/APIReference/API_DeleteMigrationProject.html
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    zones = [
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "zone-type", "Values": ["availability-zone"]},
                {"Name": "state", "Values": ["available"]},
            ]
        )["AvailabilityZones"]
    ][:2]
    assert len(zones) == 2, f"needed two available zones in {ctx.region}, got {zones!r}"

    _vpc_role(ctx, iam)
    secret_arn, access_role_arn = _secret_access(ctx, iam, sm, tag)

    vpc = ec2.create_vpc(
        CidrBlock="10.75.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.75.{i + 1}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(sid)

    group = ctx.unique_name("sim2real-behav-dms-sg-")
    _subnet_group(dms, group, subnets)
    ctx.on_cleanup(
        _teardown(
            lambda: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=group),
            "ResourceNotFoundFault",
        )
    )

    profile = ctx.unique_name("sim2real-behav-dms-ip-")
    dms.create_instance_profile(
        InstanceProfileName=profile,
        SubnetGroupIdentifier=group,
        PubliclyAccessible=False,
        Tags=tag,
    )

    def _drop_profile(p=profile) -> None:
        dms.delete_instance_profile(InstanceProfileIdentifier=p)
        _wait_gone(
            lambda: dms.describe_instance_profiles(
                Filters=[{"Name": "instance-profile-identifier", "Values": [p]}]
            ),
            "the instance profile",
        )

    ctx.on_cleanup(_teardown(_drop_profile, "ResourceNotFoundFault"))

    source = ctx.unique_name("sim2real-behav-dms-src-")
    dms.create_data_provider(
        DataProviderName=source,
        Engine="postgres",
        Settings={
            "PostgreSqlSettings": {
                "ServerName": "source.example.com",
                "Port": 5432,
                "DatabaseName": "inventory",
                "SslMode": "none",
            }
        },
        Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: dms.delete_data_provider(DataProviderIdentifier=source),
            "ResourceNotFoundFault",
        )
    )
    target = ctx.unique_name("sim2real-behav-dms-tgt-")
    dms.create_data_provider(
        DataProviderName=target,
        Engine="postgres",
        Settings={
            "PostgreSqlSettings": {
                "ServerName": "target.example.com",
                "Port": 5432,
                "DatabaseName": "inventory",
                "SslMode": "none",
            }
        },
        Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: dms.delete_data_provider(DataProviderIdentifier=target),
            "ResourceNotFoundFault",
        )
    )

    project = ctx.unique_name("sim2real-behav-dms-mp-")
    created = _create_project(
        dms,
        MigrationProjectName=project,
        SourceDataProviderDescriptors=[
            {
                "DataProviderIdentifier": source,
                "SecretsManagerSecretId": secret_arn,
                "SecretsManagerAccessRoleArn": access_role_arn,
            }
        ],
        TargetDataProviderDescriptors=[
            {
                "DataProviderIdentifier": target,
                "SecretsManagerSecretId": secret_arn,
                "SecretsManagerAccessRoleArn": access_role_arn,
            }
        ],
        InstanceProfileIdentifier=profile,
        Tags=tag,
    )["MigrationProject"]
    project_arn = created["MigrationProjectArn"]

    def _drop_project(arn=project_arn) -> None:
        dms.delete_migration_project(MigrationProjectIdentifier=arn)
        _wait_gone(
            lambda: dms.describe_migration_projects(
                Filters=[{"Name": "migration-project-identifier", "Values": [arn]}]
            ),
            "the migration project",
        )

    ctx.on_cleanup(_teardown(_drop_project, "ResourceNotFoundFault"))
    _dms_arn(ctx, project_arn, "migration-project")

    listed = dms.describe_migration_projects(
        Filters=[{"Name": "migration-project-identifier", "Values": [project_arn]}]
    )["MigrationProjects"]
    assert [p["MigrationProjectName"] for p in listed] == [project], (
        f"the new migration project read back as {listed!r}"
    )
    migration = ctx.unique_name("sim2real-behav-dms-dm-")
    dm_arn = _create_migration(
        dms,
        DataMigrationName=migration,
        MigrationProjectIdentifier=project_arn,
        DataMigrationType="full-load",
        ServiceAccessRoleArn=access_role_arn,
        EnableCloudwatchLogs=False,
        Tags=tag,
    )["DataMigration"]["DataMigrationArn"]

    def _describe_migration(a=dm_arn):
        return dms.describe_data_migrations(
            Filters=[{"Name": "data-migration-identifier", "Values": [a]}]
        )

    def _drop_migration(a=dm_arn) -> None:
        dms.delete_data_migration(DataMigrationIdentifier=a)
        _wait_gone(_describe_migration, "the data migration")

    ctx.on_cleanup(_teardown(_drop_migration, "ResourceNotFoundFault"))
    _dms_arn(ctx, dm_arn, "data-migration")

    found = _describe_migration()["DataMigrations"]
    assert [(m["DataMigrationName"], m["MigrationProjectArn"]) for m in found] == [
        (migration, project_arn)
    ], f"the data migration read back as {found!r}"

    blocked = _refusal(lambda: dms.delete_migration_project(MigrationProjectIdentifier=project_arn))
    expected = (
        "InvalidResourceStateFault",
        "You try to delete a migration project. "
        "DMS can't run this operation because the migration project is being used.",
    )
    assert blocked == expected, (
        f"deleting a project with a data migration gave {blocked!r}, expected {expected!r}"
    )
    still = dms.describe_migration_projects(
        Filters=[{"Name": "migration-project-identifier", "Values": [project_arn]}]
    )["MigrationProjects"]
    assert [p["MigrationProjectName"] for p in still] == [project], (
        f"after the refused delete the project read back as {still!r}"
    )

    _drop_migration()
    code, message = _refusal(lambda: dms.delete_data_migration(DataMigrationIdentifier=dm_arn))
    # The message names the data migration's resource id; compare only the wording around it.
    stale = (code, message.replace(dm_arn.rsplit(":", 1)[1], "<id>"))
    dead_migration = (
        "ResourceNotFoundFault",
        "DMS can\u2019t find the '<id>' data migration. Check that the data "
        "migration exists in your Region or choose another data migration.",
    )
    assert stale == dead_migration, (
        f"deleting the deleted data migration gave {stale!r}, expected {dead_migration!r}"
    )
    _drop_project()
    gone = _refusal(
        lambda: dms.describe_migration_projects(
            Filters=[{"Name": "migration-project-identifier", "Values": [project_arn]}]
        )
    )
    no_project = (
        "ResourceNotFoundFault",
        "DMS can't find migration project that match the provided filters. "
        "Change the filter values, and try again.",
    )
    assert gone == no_project, f"reading the deleted project gave {gone!r}, expected {no_project!r}"
    again = _refusal(lambda: dms.delete_migration_project(MigrationProjectIdentifier=project_arn))
    dead_project = (
        "ResourceNotFoundFault",
        "DMS can't find the migration project. Check that the migration project exists in "
        "your AWS Region or choose another migration project.",
    )
    assert again == dead_project, (
        f"deleting the deleted project again gave {again!r}, expected {dead_project!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
