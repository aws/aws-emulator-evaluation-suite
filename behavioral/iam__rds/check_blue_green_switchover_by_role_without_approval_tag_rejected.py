"""blue-green-switchover-by-role-without-approval-tag-rejected."""

from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-switchover-by-role-without-approval-tag-rejected"
GROUP = "blue-green-tags"
SERVICES = ["iam", "rds"]

_ENGINE = "mysql"
_CLASS = "db.t4g.micro"
_APPROVAL_KEY = "sim2real-approval"
_SESSION = "switchover-operator"
_POLICY = "approved-switchover"
_BUSY = ("DependencyViolation", "InvalidDBSubnetGroupStateFault", "InvalidDBInstanceState")


def _code(exc):
    return exc.response["Error"]["Code"]


def _refusal(fn):
    """The (code, message) fn() is refused with; an acceptance raises."""
    try:
        fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"]["Message"]
    raise AssertionError("the call was expected to be refused, but it was accepted")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what, cap_s):
    """read() until done(value); backs off from 2 s to 30 s and raises at the deadline."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + budget
    delay = 2.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not observed within {budget:.0f}s; last {got!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _retry_busy(fn, not_found, attempts=10):
    """A delete that waits out a dependency still being released; not-found means done."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if _code(exc) == not_found:
                return
            if _code(exc) not in _BUSY or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if _code(exc) == "DBInstanceNotFound":
            return None
        raise


def _deployment(rds, bg_id):
    try:
        return rds.describe_blue_green_deployments(
            BlueGreenDeploymentIdentifier=bg_id)["BlueGreenDeployments"][0]
    except ClientError as exc:
        if _code(exc) == "BlueGreenDeploymentNotFoundFault":
            return None
        raise


def _wait_gone(read, what, cap_s):
    end = time.monotonic() + cap_s
    delay = 2.0
    while read() is not None:
        if time.monotonic() >= end:
            raise RuntimeError(f"{what} still present {cap_s}s into teardown")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _delete_deployment(rds, bg_id, green_ids):
    """Delete the deployment (and its green side unless it switched over) and wait it is gone."""
    bg = _deployment(rds, bg_id)
    if bg is None:
        return
    green_ids.extend(m["TargetMember"].rsplit(":", 1)[-1]
                     for m in bg.get("SwitchoverDetails", []) if m.get("TargetMember"))
    extra = {} if bg["Status"] == "SWITCHOVER_COMPLETED" else {"DeleteTarget": True}
    try:
        rds.delete_blue_green_deployment(BlueGreenDeploymentIdentifier=bg_id, **extra)
    except ClientError as exc:
        if _code(exc) != "BlueGreenDeploymentNotFoundFault":
            raise
    _wait_gone(lambda: _deployment(rds, bg_id), f"blue/green deployment {bg_id}", 600)


def _delete_instances(rds, idents):
    """Issue every delete first, then wait for all of them, so the waits overlap."""
    for ident in dict.fromkeys(idents):
        for attempt in range(10):
            inst = _instance(rds, ident)
            if inst is None or inst["DBInstanceStatus"] == "deleting":
                break
            try:
                rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                       DeleteAutomatedBackups=True)
                break
            except ClientError as exc:
                if _code(exc) == "DBInstanceNotFound":
                    break
                if _code(exc) != "InvalidDBInstanceState" or attempt == 9:
                    raise
            time.sleep(min(5.0 * 2 ** attempt, 60.0))
    for ident in dict.fromkeys(idents):
        _wait_gone(lambda i=ident: _instance(rds, i), f"db instance {ident}", 1200)


def _password():
    alphabet = string.ascii_letters + string.digits
    return "Pw" + "".join(secrets.choice(alphabet) for _ in range(30))


def _network(ctx, ec2, rds, name, version, sim_tags):
    """An isolated VPC (no gateway) with two subnets in zones offering the class, as a subnet group."""
    offered = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=_ENGINE, EngineVersion=version, DBInstanceClass=_CLASS):
        for opt in page["OrderableDBInstanceOptions"]:
            offered.update(z["Name"] for z in opt.get("AvailabilityZones", []))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert len(zones) >= 2, f"two available zones must offer {_CLASS}; got {zones!r}"
    vpc_id = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": sim_tags + [{"Key": "Name", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_busy(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.63.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": sim_tags}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet_id: _retry_busy(
            lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnet_ids.append(subnet_id)
    group = rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real blue/green",
        SubnetIds=subnet_ids, Tags=sim_tags)["DBSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name), "DBSubnetGroupNotFoundFault"))
    return group["DBSubnetGroupArn"]


def _tag_map(rds, arn):
    return {t["Key"]: t["Value"] for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}


def _policy(tag_condition):
    """Switchover, only where the deployment carries a tag when one is given, plus the instance
    changes a switchover makes on the caller's behalf and the reads that show the policy in effect.
    Only the unconditioned version allows DescribeDBSubnetGroups."""
    switchover = {"Effect": "Allow", "Action": "rds:SwitchoverBlueGreenDeployment", "Resource": "*"}
    reads = ["rds:ListTagsForResource", "rds:DescribeDBInstances", "rds:DescribeBlueGreenDeployments"]
    if tag_condition:
        switchover["Condition"] = {"StringEquals": tag_condition}
    else:
        reads.append("rds:DescribeDBSubnetGroups")
    return json.dumps({"Version": "2012-10-17", "Statement": [
        switchover,
        {"Effect": "Allow", "Resource": "*", "Action": [
            "rds:ModifyDBCluster", "rds:ModifyDBInstance", "rds:ModifyGlobalCluster",
            "rds:PromoteReadReplica", "rds:PromoteReadReplicaDBCluster", *reads]}]})


def _retry_denied(fn, attempts=10, cap_s=30.0):
    """A new role, session or policy version is refused until IAM propagates it; anything else
    raises."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _code(exc) not in ("AccessDenied", "InvalidClientTokenId") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, cap_s)
    raise AssertionError("unreachable")


def _session(ctx, sts, role_arn, session_name):
    """(assumed-role ARN, RDS client) for a new session of the role."""
    creds = _retry_denied(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=3600))
    c = creds["Credentials"]
    return creds["AssumedRoleUser"]["Arn"], ctx.client("rds", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role allowed SwitchoverBlueGreenDeployment only on a deployment tag the deployment lacks is
    refused and nothing switches; a role granted the same call unconditioned renames blue -old1.
    The tag-scoped grant is graded only by that refusal, never by a tagged deployment's acceptance.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/blue-green-deployments-switching.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    approval = ctx.unique_name("approved-")
    sim_tags = [{"Key": "sim2real", "Value": CHECK}]

    version = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)[
        "DBEngineVersions"][0]["EngineVersion"]
    name = ctx.unique_name("sim2real-xsvc-bga-")
    _network(ctx, ec2, rds, name, version, sim_tags)

    role_name = ctx.unique_name("sim2real-xsvc-swo-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=sim_tags)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY,
                        PolicyDocument=_policy({f"aws:ResourceTag/{_APPROVAL_KEY}": approval}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName=_POLICY), "NoSuchEntity"))
    # The unconditioned grant sits on its own role, created now so IAM has it in effect by the end.
    granted_name = ctx.unique_name("sim2real-xsvc-swg-")
    granted_arn = iam.create_role(RoleName=granted_name, AssumeRolePolicyDocument=json.dumps(trust),
                                  Tags=sim_tags)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=granted_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=granted_name, PolicyName=_POLICY, PolicyDocument=_policy(None))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=granted_name, PolicyName=_POLICY), "NoSuchEntity"))

    rds.create_db_instance(
        DBInstanceIdentifier=name, Engine=_ENGINE, EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp3", MasterUsername="bgadmin",
        MasterUserPassword=_password(), DBSubnetGroupName=name, MultiAZ=False,
        # Blue/green on RDS for MySQL needs automated backups, which turn binary logging on.
        BackupRetentionPeriod=1, PubliclyAccessible=False, DeletionProtection=False,
        Tags=sim_tags)
    green_ids: list[str] = []
    ctx.on_cleanup(lambda: _delete_instances(rds, [name, f"{name}-old1", *green_ids]))
    blue = _poll(ctx, lambda: _instance(rds, name),
                 lambda i: i is not None and i["DBInstanceStatus"] == "available",
                 f"db instance {name} available", 1200)
    blue_arn = blue["DBInstanceArn"]

    bg_id = rds.create_blue_green_deployment(
        BlueGreenDeploymentName=ctx.unique_name("sim2real-xsvc-bgd-"), Source=blue_arn,
        Tags=sim_tags)["BlueGreenDeployment"]["BlueGreenDeploymentIdentifier"]
    ctx.on_cleanup(lambda: _delete_deployment(rds, bg_id, green_ids))
    assert re.fullmatch(r"bgd-[a-z0-9]+", bg_id), (
        f"the deployment identifier is bgd- and lowercase alphanumerics; got {len(bg_id)} chars")
    bg_arn = f"arn:{partition}:rds:{ctx.region}:{ctx.account}:deployment:{bg_id}"
    bg = _poll(ctx, lambda: _deployment(rds, bg_id),
               lambda b: b is not None and b["Status"] == "AVAILABLE",
               f"blue/green deployment {bg_id} AVAILABLE", 1500)
    members = [m for m in bg["SwitchoverDetails"] if m["SourceMember"] == blue_arn]
    assert len(members) == 1 and members[0].get("TargetMember"), (
        f"one green member must pair the blue instance; got {bg['SwitchoverDetails']!r}")
    green_id = members[0]["TargetMember"].rsplit(":", 1)[-1]
    green_ids.append(green_id)
    # Switchover refuses while the green instance itself is not yet available.
    green = _poll(ctx, lambda: _instance(rds, green_id),
                  lambda i: i is not None and i["DBInstanceStatus"] == "available",
                  f"green instance {green_id} available", 900)

    session_arn, rds_as_role = _session(ctx, sts, role_arn, _SESSION)
    # The unconditioned statement of the same policy answering shows the policy is in effect.
    probe = _retry_denied(lambda: _tag_map(rds_as_role, blue_arn))
    assert probe == {"sim2real": CHECK}, f"the role must read the blue tags; got {probe!r}"

    denied = _refusal(lambda: rds_as_role.switchover_blue_green_deployment(
        BlueGreenDeploymentIdentifier=bg_id, SwitchoverTimeout=600))
    assert denied == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: rds:SwitchoverBlueGreenDeployment on "
        f"resource: {bg_arn} because no identity-based policy allows the "
        f"rds:SwitchoverBlueGreenDeployment action")), (
        f"a deployment without the approval tag must refuse the role's switchover; got {denied!r}")
    held = _deployment(rds, bg_id)
    assert held is not None and held["Status"] == "AVAILABLE", (
        f"the refused switchover must leave the deployment AVAILABLE; got {held!r}")
    still_blue = _instance(rds, name)
    assert still_blue["DbiResourceId"] == blue["DbiResourceId"], (
        f"the refused switchover must leave the blue name on blue; got {still_blue!r}")
    assert _instance(rds, f"{name}-old1") is None, "the refused switchover must rename nothing"

    # Positive control: the role whose switchover grant carries no condition.
    _, rds_granted = _session(ctx, sts, granted_arn, _SESSION)
    # Only the unconditioned policy allows this read; its answer shows that policy is in effect.
    groups = _retry_denied(lambda: rds_granted.describe_db_subnet_groups(
        DBSubnetGroupName=name)["DBSubnetGroups"], cap_s=60.0)
    assert [g["DBSubnetGroupName"] for g in groups] == [name], (
        f"the restored policy must let the role read its subnet group; got {len(groups)} groups")
    accepted = rds_granted.switchover_blue_green_deployment(
        BlueGreenDeploymentIdentifier=bg_id, SwitchoverTimeout=600)
    assert accepted["BlueGreenDeployment"]["BlueGreenDeploymentIdentifier"] == bg_id, (
        f"the accepted switchover must answer for its deployment; got {accepted!r}")
    _poll(ctx, lambda: _deployment(rds, bg_id),
          lambda b: b is not None and b["Status"] == "SWITCHOVER_COMPLETED",
          f"blue/green deployment {bg_id} SWITCHOVER_COMPLETED", 1200)
    promoted = _instance(rds, name)
    assert promoted is not None and promoted["DbiResourceId"] == green["DbiResourceId"], (
        f"after the role's switchover the blue name must resolve to green; got {promoted!r}")
    demoted = _instance(rds, f"{name}-old1")
    assert demoted is not None and demoted["DbiResourceId"] == blue["DbiResourceId"], (
        f"the former blue instance must be renamed with -old1; got {demoted!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
