"""blue-green-green-instance-copies-blue-tags-and-tag-scoped-role-reads-it."""

from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-green-instance-copies-blue-tags-and-tag-scoped-role-reads-it"
GROUP = "blue-green-tags"
SERVICES = ["iam", "rds"]

_ENGINE = "mysql"
_CLASS = "db.t4g.micro"
_TIER_KEY = "sim2real-tier"
_SESSION = "tier-reader"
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
    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": sim_tags + [{"Key": "Name", "Value": name}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_busy(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.61.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": sim_tags}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet_id: _retry_busy(
            lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        subnet_ids.append(subnet_id)
    group = rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real blue/green tag inheritance",
        SubnetIds=subnet_ids, Tags=sim_tags)["DBSubnetGroup"]
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name), "DBSubnetGroupNotFoundFault"))
    return group["DBSubnetGroupArn"]


def _tag_map(rds, arn):
    return {t["Key"]: t["Value"] for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}


def _retry_denied(fn, attempts=10):
    """A new role or session is refused until IAM propagates it; anything else raises."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _code(exc) not in ("AccessDenied", "InvalidClientTokenId") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A blue/green deployment's green DB instance carries the blue instance's tags, so a role
    whose policy allows ListTagsForResource only on that tag value reads green, and is refused on
    the deployment's subnet group, which lacks the tag.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/blue-green-deployments-creating.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    tier = ctx.unique_name("tier-")
    sim_tags = [{"Key": "sim2real", "Value": CHECK}]

    version = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)[
        "DBEngineVersions"][0]["EngineVersion"]
    name = ctx.unique_name("sim2real-xsvc-bgt-")
    subnet_group_arn = _network(ctx, ec2, rds, name, version, sim_tags)

    role_name = ctx.unique_name("sim2real-xsvc-tier-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=sim_tags)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="tier-tag-reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "rds:ListTagsForResource", "Resource": "*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{_TIER_KEY}": tier}}}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role_name, PolicyName="tier-tag-reader"), "NoSuchEntity"))

    blue_tags = sim_tags + [{"Key": _TIER_KEY, "Value": tier}]
    rds.create_db_instance(
        DBInstanceIdentifier=name, Engine=_ENGINE, EngineVersion=version, DBInstanceClass=_CLASS,
        AllocatedStorage=20, StorageType="gp3", MasterUsername="bgadmin",
        MasterUserPassword=_password(), DBSubnetGroupName=name, MultiAZ=False,
        # Blue/green on RDS for MySQL needs automated backups, which turn binary logging on.
        BackupRetentionPeriod=1, PubliclyAccessible=False, DeletionProtection=False,
        Tags=blue_tags)
    green_ids: list[str] = []
    ctx.on_cleanup(lambda: _delete_instances(rds, [name, f"{name}-old1", *green_ids]))
    blue = _poll(ctx, lambda: _instance(rds, name),
                 lambda i: i is not None and i["DBInstanceStatus"] == "available",
                 f"db instance {name} available", 1500)
    blue_arn = blue["DBInstanceArn"]

    bg_id = rds.create_blue_green_deployment(
        BlueGreenDeploymentName=ctx.unique_name("sim2real-xsvc-bgd-"), Source=blue_arn,
        Tags=sim_tags)["BlueGreenDeployment"]["BlueGreenDeploymentIdentifier"]
    ctx.on_cleanup(lambda: _delete_deployment(rds, bg_id, green_ids))
    assert re.fullmatch(r"bgd-[a-z0-9]+", bg_id), (
        f"the deployment identifier is bgd- and lowercase alphanumerics; got {len(bg_id)} chars")
    bg = _poll(ctx, lambda: _deployment(rds, bg_id),
               lambda b: b is not None and b["Status"] == "AVAILABLE",
               f"blue/green deployment {bg_id} AVAILABLE", 1700)
    members = [m for m in bg["SwitchoverDetails"] if m["SourceMember"] == blue_arn]
    assert len(members) == 1 and members[0].get("TargetMember"), (
        f"one green member must pair the blue instance; got {bg['SwitchoverDetails']!r}")
    green_arn = members[0]["TargetMember"]
    green_id = green_arn.rsplit(":", 1)[-1]
    green_ids.append(green_id)
    assert green_id.startswith(f"{name}-green-"), (
        f"the green instance is named after blue plus -green-; got {len(green_id)} chars")

    want = {t["Key"]: t["Value"] for t in blue_tags}
    seen_blue = _tag_map(rds, blue_arn)
    assert seen_blue == want, f"the blue instance must carry exactly its tags; got {seen_blue!r}"
    # Green carries blue's tags plus the system tag naming the deployment that made it.
    want_green = {**want, "aws:rds:BlueGreenDeploymentId": bg_id}
    seen_green = _poll(ctx, lambda: _tag_map(rds, green_arn), lambda t: t == want_green,
                       "the blue tags on the green instance", 300)
    assert seen_green == want_green, f"green tags {seen_green!r}"

    creds = _retry_denied(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=_SESSION, DurationSeconds=900))
    session_arn = creds["AssumedRoleUser"]["Arn"]
    c = creds["Credentials"]
    rds_as_role = ctx.client("rds", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})

    via_role_blue = _retry_denied(lambda: _tag_map(rds_as_role, blue_arn))
    assert via_role_blue == want, f"the role must read the blue tags; got {via_role_blue!r}"
    # The blue read above already waited out the new session; green is read once.
    via_role_green = _tag_map(rds_as_role, green_arn)
    assert via_role_green == want_green, (
        f"the tier tag copied to green must admit the role there; got {via_role_green!r}")

    denied = _refusal(lambda: rds_as_role.list_tags_for_resource(ResourceName=subnet_group_arn))
    assert denied == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: rds:ListTagsForResource on resource: "
        f"{subnet_group_arn} because no identity-based policy allows the "
        f"rds:ListTagsForResource action")), (
        f"a resource without the tier tag must stay closed to the role; got {denied!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
