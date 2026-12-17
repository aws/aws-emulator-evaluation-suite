"""domain-failover-without-replica-rejected-applies-to-inactive-replica."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-failover-without-replica-rejected-applies-to-inactive-replica"
GROUP = "domain-routing"
SERVICES = ["cognito-idp", "route53"]

_LABEL = {"sim2real": "failover-inactive-replica"}
_PROVISION_S = 900.0  # a new replica takes minutes to leave CREATING
_DOMAIN_S = 300.0


def _undo(fn, *gone_codes: str):
    """A cleanup calling ``fn``; only the resource's own not-found codes count as done."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait(ctx, read, ok, budget_s: float, what: str):
    """Read until ``ok(value)``, bounded by ``budget_s`` and the time the runner leaves."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _replica_status(idp, pool_id: str, region: str):
    for replica in idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]:
        if replica["RegionName"] == region:
            return replica["Status"]
    return None


def _drop_replica(ctx, idp, pool_id: str, region: str) -> None:
    """Delete the replica once it has left CREATING, and wait until it no longer lists."""
    state = _wait(ctx, lambda: _replica_status(idp, pool_id, region),
                  lambda s: s != "CREATING", _PROVISION_S, "replica out of CREATING")
    if state == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        state = _wait(ctx, lambda: _replica_status(idp, pool_id, region),
                      lambda s: s in ("INACTIVE", None), 300.0, "replica INACTIVE")
    if state == "INACTIVE":
        idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
    _wait(ctx, lambda: _replica_status(idp, pool_id, region), lambda s: s is None,
          _PROVISION_S, "replica removed")


def _drop_pool(ctx, idp, pool_id: str) -> None:
    """Delete the pool and wait until it no longer describes, before its key is scheduled."""
    _undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")()

    def present() -> bool:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _wait(ctx, present, lambda p: not p, 120.0, "user pool deleted")


def _domain(idp, prefix: str) -> dict:
    return idp.describe_user_pool_domain(Domain=prefix)["DomainDescription"]


def _drop_domain(ctx, idp, prefix: str, pool_id: str) -> None:
    """Delete the prefix domain and wait until it no longer describes."""
    # A deleted domain describes empty, while deleting it again answers InvalidParameterException.
    if not _domain(idp, prefix):
        return
    _undo(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
          "ResourceNotFoundException")()
    _wait(ctx, lambda: _domain(idp, prefix), lambda d: not d, 180.0, "domain deleted")


def _key_policy(account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "PoolDataKeys", "Effect": "Allow",
             "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Failover routing that names the pool's own Route 53 health check is refused for a Region with
    no replica and leaves no routing; once a replica there settles INACTIVE, the same call applies.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    # The replica's Region must differ from the pool's: us-east-1, or us-west-2 from us-east-1.
    second = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms = ctx.client("kms")
    kms_second = ctx.client("kms", region=second)
    idp = ctx.client("cognito-idp")
    r53 = ctx.client("route53")

    policy = _key_policy(ctx.account)
    key = kms.create_key(MultiRegion=True, Policy=policy,
                         Description=ctx.unique_name("sim2real-xsvc-fo-key-"),
                         Tags=[{"TagKey": "sim2real", "TagValue": _LABEL["sim2real"]}])["KeyMetadata"]
    assert re.fullmatch(r"mrk-[0-9a-f]{32}", key["KeyId"]), f"a multi-Region key id reads {key['KeyId']!r}"
    expected_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key['KeyId']}"
    assert key["Arn"] == expected_arn, f"the key ARN reads {key['Arn']!r}, expected {expected_arn!r}"
    ctx.on_cleanup(lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    kms.replicate_key(KeyId=key["KeyId"], ReplicaRegion=second, Policy=policy,
                      Tags=[{"TagKey": "sim2real", "TagValue": _LABEL["sim2real"]}])
    ctx.on_cleanup(lambda k=key["KeyId"]: kms_second.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    _wait(ctx, lambda: kms_second.describe_key(KeyId=key["KeyId"])["KeyMetadata"]["KeyState"],
          lambda s: s == "Enabled", 120.0, "replica key Enabled")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-fo-pool-"),
        UserPoolTier="ESSENTIALS",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key["Arn"]},
        UserPoolTags=_LABEL,
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _drop_pool(ctx, idp, p))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"the user pool id reads {pool_id!r}"

    # A calculated health check with no children probes no endpoint and reports healthy.
    check_id = r53.create_health_check(
        CallerReference=str(uuid.uuid4()),
        HealthCheckConfig={"Type": "CALCULATED", "HealthThreshold": 0, "ChildHealthChecks": []},
    )["HealthCheck"]["Id"]
    ctx.on_cleanup(_undo(lambda c=check_id: r53.delete_health_check(HealthCheckId=c), "NoSuchHealthCheck"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", check_id), (
        f"the health check id reads {check_id!r}")
    r53.change_tags_for_resource(ResourceType="healthcheck", ResourceId=check_id, AddTags=[
        {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-fo-hc-")},
        {"Key": "sim2real", "Value": _LABEL["sim2real"]}])
    listed = r53.get_health_check(HealthCheckId=check_id)["HealthCheck"]
    assert listed["HealthCheckConfig"]["Type"] == "CALCULATED", f"the health check reads back {listed!r}"

    prefix = ctx.unique_name("sim2real-fo-")[:63].lower()
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2)
    ctx.on_cleanup(lambda p=prefix, u=pool_id: _drop_domain(ctx, idp, p, u))
    _wait(ctx, lambda: _domain(idp, prefix).get("Status"), lambda s: s == "ACTIVE", _DOMAIN_S, "domain ACTIVE")

    routing = {"Failover": {"SecondaryRegion": second, "PrimaryRoute53HealthCheckId": check_id}}
    got = _refused(lambda: idp.update_user_pool_domain(
        Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2, Routing=routing))
    expected = ("InvalidParameterException", f"Region {second} is not active for the user pool")
    assert got == expected, f"failover to a Region with no replica answered {got!r}, expected {expected!r}"
    before = _domain(idp, prefix)
    assert "Routing" not in before, f"a refused failover left routing on the domain: {before.get('Routing')!r}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=second)
    ctx.on_cleanup(lambda p=pool_id: _drop_replica(ctx, idp, p, second))
    settled = _wait(ctx, lambda: _replica_status(idp, pool_id, second),
                    lambda s: s not in ("CREATING", None), _PROVISION_S, "replica provisioned")
    assert settled == "INACTIVE", f"a new replica settled {settled!r}, expected 'INACTIVE'"

    # The identical call now applies, with the replica still INACTIVE.
    idp.update_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=2, Routing=routing)
    # A domain routing to the replica Region goes before the replica does.
    ctx.on_cleanup(lambda p=prefix, u=pool_id: _drop_domain(ctx, idp, p, u))
    after = _wait(ctx, lambda: _domain(idp, prefix), lambda d: d.get("Status") == "ACTIVE",
                  _DOMAIN_S, "domain ACTIVE after routing")
    assert "Routing" in after, f"the applied failover is missing from the domain: {after!r}"
    failover = after["Routing"]["Failover"]
    assert failover.get("SecondaryRegion") == second, (
        f"the domain describes failover Region {failover.get('SecondaryRegion')!r}, expected {second!r}")
    assert failover.get("PrimaryRoute53HealthCheckId") == check_id, (
        "the domain's failover names a health check other than the one created here: "
        f"{failover.get('PrimaryRoute53HealthCheckId')!r}")
    assert _replica_status(idp, pool_id, second) == "INACTIVE", "applying failover changed the replica status"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
