"""vvd-agent-role-deletes-denied-while-owner-deletes-succeed."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-agent-role-deletes-denied-while-owner-deletes-succeed"
GROUP = "auth_enforcement"
SERVICES = ["dynamodb", "ec2", "elasticache"]

#: The agent role's permissions are READ from the suite's deployed template, never restated here.
TEMPLATE = Path(__file__).parent / "deployments" / "vvd-agent-role" / "template.json"

#: A fresh role is assumable after ~10 s and its policy reaches each service a beat later
#: (measured); the bound covers the tail. A table settles ACTIVE in seconds; the bound is the tail.
_PROPAGATION_DEADLINE_S = 120.0
_TABLE_DEADLINE_S = 180.0
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]
#: Each service's authorization refusal code: what a target must answer when no Allow matches.
_DENIED = {"dynamodb": "AccessDeniedException", "ec2": "UnauthorizedOperation",
           "elasticache": "AccessDenied"}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An agent role that may create a VPC, subnet, cache subnet group and table cannot delete them.

    Each agent delete is refused with its service's authorization code and changes nothing; the
    owner's identical deletes then succeed, so the refusal is the role's missing Delete grant.
    """
    owner = {s: ctx.client(s) for s in SERVICES}
    role_arn = _agent_role(ctx)  # built from the template's trust and policy, so no stack is needed
    creds = _assume(ctx, role_arn)
    agent = {s: ctx.client(s, creds=creds) for s in SERVICES}
    names = {"group": ctx.unique_name("sim2real-vvd-"), "table": ctx.unique_name("sim2real-vvd-")}
    made: dict = {}
    ctx.on_cleanup(lambda: _owner_teardown_net(owner, made, names))  # BEFORE anything is created

    # Positive control: the agent's creates are allowed (polled only on the authorization refusal
    # a fresh session can still meet), and the owner reads each one back.
    made["vpc"] = _as_agent(lambda: agent["ec2"].create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _RES_TAGS}])["Vpc"]["VpcId"], "ec2")
    zone = agent["ec2"].describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"][0]["ZoneName"]
    made["subnet"] = _as_agent(lambda: agent["ec2"].create_subnet(
        VpcId=made["vpc"], CidrBlock="10.0.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _RES_TAGS}])["Subnet"]["SubnetId"], "ec2")
    _as_agent(lambda: agent["elasticache"].create_cache_subnet_group(
        CacheSubnetGroupName=names["group"], CacheSubnetGroupDescription="sim2real vvd agent group",
        SubnetIds=[made["subnet"]]), "elasticache")
    # No replication group: the subnet group's delete is refused by the same missing grant.
    made["group"] = names["group"]
    _as_agent(lambda: agent["dynamodb"].create_table(
        TableName=names["table"],
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST"), "dynamodb")
    made["table"] = names["table"]
    # A CREATING table refuses DeleteTable for a reason that is not the one under test.
    _poll(lambda: owner["dynamodb"].describe_table(TableName=names["table"])["Table"]["TableStatus"],
          lambda s: s == "ACTIVE", timeout_s=_TABLE_DEADLINE_S, description="the agent's table ACTIVE")
    before = _describe_all(owner, made)
    assert before == {"vpc": made["vpc"], "subnet": (made["subnet"], made["vpc"]),
                      "group": (made["vpc"], [made["subnet"]]), "table": "ACTIVE"}, (
        f"the owner should read back every agent create, read {before!r}")

    # The refusals: no Delete action is granted to the agent in any of the three services.
    deletes = _deletes(made)
    for svc, label, call in deletes:
        code = _refusal(lambda: call(agent[svc]))
        assert code == _DENIED[svc], (
            f"the agent's {label} should be refused with {_DENIED[svc]!r}, got {code!r}")
    # Effect absent: every resource the agent tried to delete still describes, unchanged.
    after = _describe_all(owner, made)
    assert after == before, f"a refused delete changed the estate: {before!r} -> {after!r}"

    # Twin: the owner's IDENTICAL calls, in the same order, succeed; then each is gone.
    for svc, label, call in deletes:
        call(owner[svc])
    for what, probe, want in _gone_probes(owner, made):
        code = _poll(lambda p=probe: _code(p), lambda c: c != _SUCCEEDED,
                     timeout_s=_TABLE_DEADLINE_S,
                     description=f"the owner-deleted {what} no longer describing")
        assert code == want, f"after the owner's delete the {what} reads {code!r}, expected {want!r}"
    made.clear()


def _agent_role(ctx) -> str:
    """The template's AgentRole in boto3: its trust (this account) and its inline policy, verbatim."""
    props = json.loads(TEMPLATE.read_text())["Resources"]["AgentRole"]["Properties"]
    policy = props["Policies"][0]
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "Action": "sts:AssumeRole"}]}
    assert [s["Action"] for s in props["AssumeRolePolicyDocument"]["Statement"]] == ["sts:AssumeRole"], (
        "the template's trust changed; re-carve this check")
    granted = sorted(a for s in policy["PolicyDocument"]["Statement"] for a in s["Action"]
                     if isinstance(s["Action"], list))
    assert not [a for a in granted if ":Delete" in a], f"the template now grants a delete: {granted!r}"
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-vvd-agent-")
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS)["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName=policy["PolicyName"],
                        PolicyDocument=json.dumps(policy["PolicyDocument"]))
    return arn


def _assume(ctx, role_arn: str) -> dict:
    """AssumeRole on the fresh role, retrying ONLY the not-yet-assumable refusal, bounded."""
    sts = ctx.client("sts")
    end = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="vvd-agent")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= end:
                raise
        time.sleep(3)


def _as_agent(fn, svc: str):
    """fn() as the agent, retrying ONLY that service's authorization refusal while the fresh
    session's policy propagates (bounded); any other outcome is returned or raised as is."""
    end = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED[svc] or time.monotonic() >= end:
                raise
        time.sleep(3)


def _deletes(made: dict):
    """(service, label, call(client)) in dependency order: the group, the subnet, the VPC, the table."""
    return [
        ("elasticache", "DeleteCacheSubnetGroup",
         lambda c: c.delete_cache_subnet_group(CacheSubnetGroupName=made["group"])),
        ("ec2", "DeleteSubnet", lambda c: c.delete_subnet(SubnetId=made["subnet"])),
        ("ec2", "DeleteVpc", lambda c: c.delete_vpc(VpcId=made["vpc"])),
        ("dynamodb", "DeleteTable", lambda c: c.delete_table(TableName=made["table"])),
    ]


def _describe_all(owner: dict, made: dict) -> dict:
    vpc = owner["ec2"].describe_vpcs(VpcIds=[made["vpc"]])["Vpcs"][0]["VpcId"]
    sub = owner["ec2"].describe_subnets(SubnetIds=[made["subnet"]])["Subnets"][0]
    grp = owner["elasticache"].describe_cache_subnet_groups(
        CacheSubnetGroupName=made["group"])["CacheSubnetGroups"][0]
    table = owner["dynamodb"].describe_table(TableName=made["table"])["Table"]["TableStatus"]
    return {"vpc": vpc, "subnet": (sub["SubnetId"], sub["VpcId"]),
            "group": (grp["VpcId"], [s["SubnetIdentifier"] for s in grp["Subnets"]]), "table": table}


def _gone_probes(owner: dict, made: dict):
    return [
        ("cache subnet group", lambda: owner["elasticache"].describe_cache_subnet_groups(
            CacheSubnetGroupName=made["group"]), "CacheSubnetGroupNotFoundFault"),
        ("subnet", lambda: owner["ec2"].describe_subnets(SubnetIds=[made["subnet"]]), "InvalidSubnetID.NotFound"),
        ("vpc", lambda: owner["ec2"].describe_vpcs(VpcIds=[made["vpc"]]), "InvalidVpcID.NotFound"),
        ("table", lambda: owner["dynamodb"].describe_table(TableName=made["table"]), "ResourceNotFoundException"),
    ]


def _owner_teardown_net(owner: dict, made: dict, names: dict) -> None:
    """Leak net: delete whatever is still recorded, in dependency order. Never raises."""
    _leaks: list = []
    steps = [
        ("group", lambda: owner["elasticache"].delete_cache_subnet_group(CacheSubnetGroupName=names["group"]),
         "CacheSubnetGroupNotFoundFault"),
        ("subnet", lambda: owner["ec2"].delete_subnet(SubnetId=made["subnet"]), "InvalidSubnetID.NotFound"),
        ("vpc", lambda: owner["ec2"].delete_vpc(VpcId=made["vpc"]), "InvalidVpcID.NotFound"),
        ("table", lambda: owner["dynamodb"].delete_table(TableName=names["table"]), "ResourceNotFoundException"),
    ]
    for key, fn, gone in steps:
        if key not in made:
            continue
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                _leaks.append((f"{key}: {exc}", exc))
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            _leaks.append((f"{key}: {type(exc).__name__}: {exc}", exc))
    if _leaks:
        raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
            (e for _, e in _leaks if e is not None), None
        )


def _drop_role(iam, name: str) -> None:
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"role {name}: {exc}") from exc


def _refusal(fn) -> str:
    """The error code fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call was expected to be refused, but it succeeded")


_SUCCEEDED = "<succeeded>"


def _code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS (for polling to an absence)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _poll(probe, predicate, *, timeout_s, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
