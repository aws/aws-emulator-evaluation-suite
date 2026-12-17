"""ipam-private-default-scope-id-resolves-to-its-private-scope."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-private-default-scope-id-resolves-to-its-private-scope"
GROUP = "ipam-scopes"
SERVICES = ["ec2"]


def _wait_for(read, done, what, limit_s=300.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    end = time.monotonic() + limit_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached within {limit_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _new_ipam(ctx, ec2, label):
    """CreateIpam, waiting out a Region slot still held by an IPAM that is being deleted."""
    pause = 2.0
    for attempt in range(8):
        try:
            return ec2.create_ipam(
                Description=label,
                OperatingRegions=[{"RegionName": ctx.region}],
                TagSpecifications=[{"ResourceType": "ipam", "Tags": [{"Key": "sim2real", "Value": label}]}],
            )["Ipam"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceLimitExceeded" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _ipam_or_none(ec2, ipam_id):
    try:
        found = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return None
        raise
    return found[0] if found else None


def _drop_ipam(ec2, ipam_id):
    """Delete the IPAM with its scopes and wait until it no longer holds the Region's slot."""
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _wait_for(
        lambda: _ipam_or_none(ec2, ipam_id),
        lambda i: i is None or i["State"] == "delete-complete",
        "IPAM deletion",
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """DescribeIpams' PrivateDefaultScopeId names a scope that DescribeIpamScopes reports as the
    IPAM's own default private scope, distinct from PublicDefaultScopeId's public one.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/getting-started-with-ipam-using-the-aws-cli.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ipam-pscope-")

    created = _new_ipam(ctx, ec2, label)
    ipam_id = created["IpamId"]
    ctx.on_cleanup(lambda iid=ipam_id: _drop_ipam(ec2, iid))
    assert re.fullmatch(r"ipam-[0-9a-f]{17}", ipam_id), f"IpamId has an unexpected form: {ipam_id!r}"

    ipam = _wait_for(
        lambda: _ipam_or_none(ec2, ipam_id),
        lambda i: i is not None and i["State"] == "create-complete",
        "IPAM create-complete",
    )
    private_id = ipam["PrivateDefaultScopeId"]
    public_id = ipam["PublicDefaultScopeId"]
    assert re.fullmatch(r"ipam-scope-[0-9a-f]{17}", private_id), (
        f"PrivateDefaultScopeId has an unexpected form: {private_id!r}"
    )
    assert re.fullmatch(r"ipam-scope-[0-9a-f]{17}", public_id), (
        f"PublicDefaultScopeId has an unexpected form: {public_id!r}"
    )
    assert private_id != public_id, f"both default scope ids are {private_id!r}"
    assert ipam["ScopeCount"] == 2, f"a new IPAM should own its 2 default scopes, ScopeCount is {ipam['ScopeCount']!r}"

    scopes = {
        s["IpamScopeId"]: s
        for s in ec2.describe_ipam_scopes(IpamScopeIds=[private_id, public_id])["IpamScopes"]
    }
    assert set(scopes) == {private_id, public_id}, (
        f"DescribeIpamScopes returned {sorted(scopes)!r} for the two default scope ids"
    )
    private = scopes[private_id]
    public = scopes[public_id]
    assert private["IpamScopeType"] == "private", (
        f"the scope PrivateDefaultScopeId names has IpamScopeType {private['IpamScopeType']!r}, expected 'private'"
    )
    assert public["IpamScopeType"] == "public", (
        f"the scope PublicDefaultScopeId names has IpamScopeType {public['IpamScopeType']!r}, expected 'public'"
    )
    for scope in (private, public):
        assert scope["IsDefault"] is True, f"scope {scope['IpamScopeType']} has IsDefault {scope['IsDefault']!r}"
        assert scope["IpamArn"] == ipam["IpamArn"], (
            f"scope {scope['IpamScopeType']} belongs to {scope['IpamArn']!r}, not the IPAM {ipam['IpamArn']!r}"
        )
        assert scope["IpamRegion"] == ctx.region, (
            f"scope {scope['IpamScopeType']} reports IpamRegion {scope['IpamRegion']!r}, expected {ctx.region!r}"
        )
    assert private["IpamScopeArn"] == f"{ipam['IpamArn'].rsplit(':', 1)[0]}:ipam-scope/{private_id}", (
        f"private scope ARN {private['IpamScopeArn']!r} does not follow the IPAM's ARN {ipam['IpamArn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
