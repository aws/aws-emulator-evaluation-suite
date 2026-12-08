"""db-proxy-modify-unknown-target-group-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "db-proxy-modify-unknown-target-group-rejected"
GROUP = "proxy"
SERVICES = ["rds"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status ``fn`` raises. An unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"]["Message"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"])
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; backs off from 2 s to 30 s between reads."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _proxy_status(rds, name: str) -> str | None:
    try:
        return rds.describe_db_proxies(DBProxyName=name)["DBProxies"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBProxyNotFoundFault":
            return None
        raise


def _delete_proxy(ctx, rds, name: str) -> None:
    """Delete the proxy once it leaves creating, then wait until it reads not found."""
    status = _poll(lambda: _proxy_status(rds, name), lambda s: s != "creating",
                   _budget(ctx, 60, 900), f"proxy {name} out of creating")
    if status is None:
        return
    if status != "deleting":
        try:
            rds.delete_db_proxy(DBProxyName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBProxyNotFoundFault":
                raise
    _poll(lambda: _proxy_status(rds, name), lambda s: s is None,
          _budget(ctx, 60, 900), f"proxy {name} deleted")


def _create_proxy(rds, **kwargs) -> dict:
    """CreateDBProxy, retried while a role created moments ago is not yet usable by RDS."""
    delay = 2.0
    for attempt in range(8):
        try:
            return rds.create_db_proxy(**kwargs)["DBProxy"]
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            if status >= 500 or attempt == 7 or exc.response["Error"]["Code"] != "InvalidParameterValue":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("CreateDBProxy was not attempted")


def _pool_percent(rds, proxy: str) -> int:
    group = rds.describe_db_proxy_target_groups(DBProxyName=proxy, TargetGroupName="default")
    return group["TargetGroups"][0]["ConnectionPoolConfig"]["MaxConnectionsPercent"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBProxyTargetGroup on an available proxy naming a target group it lacks is refused
    with DBProxyTargetGroupNotFoundFault (404) and changes nothing; the default group accepts it.
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    net = ctx.network()
    zones = [z for z in net.availability_zones if z in net.subnets][:2]
    assert len(zones) == 2, f"the network offers subnets in {zones!r}; two zones are needed"

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-behav-pxtg-"),
        SecretString=json.dumps({"username": "dbuser", "password": secrets.token_hex(16)}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-behav-pxtg-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_secret = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-secret",
                        PolicyDocument=json.dumps(read_secret))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-secret"), "NoSuchEntity"))

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-pxtg-sg-"), Description="proxy, no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))

    proxy = ctx.unique_name("sim2real-behav-pxtg-")
    created = _create_proxy(
        rds, DBProxyName=proxy, EngineFamily="MYSQL", RoleArn=role_arn,
        Auth=[{"AuthScheme": "SECRETS", "SecretArn": secret_arn, "IAMAuth": "DISABLED"}],
        VpcSubnetIds=[net.subnets[z] for z in zones], VpcSecurityGroupIds=[sg_id],
        RequireTLS=True, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_proxy(ctx, rds, proxy))
    assert created["DBProxyName"] == proxy, f"CreateDBProxy named {created['DBProxyName']!r}"
    _poll(lambda: _proxy_status(rds, proxy), lambda s: s == "available",
          _budget(ctx, 120, 1200), f"proxy {proxy} available")

    rds.modify_db_proxy_target_group(DBProxyName=proxy, TargetGroupName="default",
                                     ConnectionPoolConfig={"MaxConnectionsPercent": 75})
    _poll(lambda: _pool_percent(rds, proxy), lambda p: p == 75,
          _budget(ctx, 30, 180), "default target group MaxConnectionsPercent 75")

    code, message, status = _refusal(lambda: rds.modify_db_proxy_target_group(
        DBProxyName=proxy, TargetGroupName="secondary",
        ConnectionPoolConfig={"MaxConnectionsPercent": 40}))
    assert (code, status) == ("DBProxyTargetGroupNotFoundFault", 404), (
        f"an unknown target group gave {code!r} ({status}): {message!r}"
    )
    assert message.startswith("Requested resource not found") and message.endswith("secondary"), (
        f"the refusal message {message!r} does not name the target group 'secondary'"
    )

    read_code, _, _ = _refusal(lambda: rds.describe_db_proxy_target_groups(
        DBProxyName=proxy, TargetGroupName="secondary"))
    assert read_code == "DBProxyTargetGroupNotFoundFault", (
        f"reading the refused target group gave {read_code!r}; it must not have been created"
    )
    assert _pool_percent(rds, proxy) == 75, "the refused call changed the default target group"

    rds.modify_db_proxy_target_group(DBProxyName=proxy, TargetGroupName="default",
                                     ConnectionPoolConfig={"MaxConnectionsPercent": 40})
    _poll(lambda: _pool_percent(rds, proxy), lambda p: p == 40,
          _budget(ctx, 30, 180), "default target group MaxConnectionsPercent 40")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
