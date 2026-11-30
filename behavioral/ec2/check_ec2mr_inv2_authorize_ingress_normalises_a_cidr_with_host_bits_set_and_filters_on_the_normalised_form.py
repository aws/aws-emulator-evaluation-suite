"""ec2mr-inv2-authorize-ingress-normalises-a-cidr-with-host-bits-set-and-filters-on-the-normalised-form."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ec2mr-inv2-authorize-ingress-normalises-a-cidr-with-host-bits-set-and-filters-on-the-normalised-form"
GROUP = "ssh-reachability"
SERVICES = ["ec2"]

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A submitted CIDR with host bits set comes back NORMALISED, and only the normalised form matches
    the server-side `ip-permission.cidr` filter — the un-normalised string the caller sent matches
    nothing, even though it round-trips if the engine merely echoes it back.
    """
    region = ctx.region
    e = ctx.client("ec2", region=region)
    stem = ctx.unique_name("sim2real-mri2-n-")

    submitted = "10.1.2.3/8"
    normalised = "10.0.0.0/8"
    gid = _sg(ctx, region, stem + "-norm", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": submitted}]},))

    perms = _poll_until(
        lambda: e.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"],
        lambda p: len(p) == 1,
        timeout_s=90.0, interval_s=2.0,
        description=f"group {gid} reports its one rule",
    )
    stored = [r["CidrIp"] for r in perms[0]["IpRanges"]]
    assert stored == [normalised], (
        f"authorizing {submitted!r} must store the network address {normalised!r}; DescribeSecurityGroups "
        f"reports {stored!r}. Echoing the submitted string back is the failure this asserts against"
    )
    assert submitted not in stored, (
        f"the submitted form {submitted!r} survived into the stored rule: {stored!r}"
    )

    # The filter keys on the STORED form.
    def matched(cidr):
        return {g["GroupId"] for g in e.describe_security_groups(Filters=[
            {"Name": "ip-permission.from-port", "Values": ["22"]},
            {"Name": "ip-permission.cidr", "Values": [cidr]}])["SecurityGroups"]}

    assert gid in matched(normalised), (
        f"group {gid!r} stores {normalised!r} but is not matched by an ip-permission.cidr filter "
        f"naming it"
    )
    assert gid not in matched(submitted), (
        f"group {gid!r} was matched by ip-permission.cidr={submitted!r}, the un-normalised form the "
        f"caller sent; the filter must key on the stored value"
    )

    # A CIDR that is ALREADY canonical (the VPC CIDR) must round-trip unchanged, so the rewrite
    # above is normalisation and not an unconditional rewrite of every value.
    canonical = ctx.network(region).cidr
    exact = _sg(ctx, region, stem + "-exact", (
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
         "IpRanges": [{"CidrIp": canonical}]},))
    exact_perms = e.describe_security_groups(GroupIds=[exact])["SecurityGroups"][0]["IpPermissions"]
    assert [r["CidrIp"] for r in exact_perms[0]["IpRanges"]] == [canonical], (
        f"the already-canonical {canonical} came back as "
        f"{[r.get('CidrIp') for r in exact_perms[0]['IpRanges']]!r}"
    )
    assert exact in matched(canonical), (
        f"the canonical group {exact!r} is not matched by ip-permission.cidr={canonical}"
    )
    assert exact not in matched(normalised), (
        f"the {canonical} group {exact!r} was matched by ip-permission.cidr={normalised!r}"
    )

def _poll_until(probe, predicate, *, timeout_s, interval_s=4.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _sg(ctx, region: str, name: str, perms=()):
    """A security group in `region`'s ctx.network() VPC, teardown registered before any ingress.

    Registered before the authorize so that a failing assertion between the two still deletes it.
    """
    e = ctx.client("ec2", region=region)
    gid = e.create_security_group(
        GroupName=name, Description=f"sim2real scenario probe {name}",
        VpcId=ctx.network(region).vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real-probe", "Value": name}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_net(ctx, region, gid))
    if perms:
        e.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid

def _delete_sg_net(ctx, region: str, gid: str) -> None:
    """The on_cleanup slot for a security group: return if already gone, retry DependencyViolation, raise the rest.

    A group still attached to an ENI fails DeleteSecurityGroup with DependencyViolation,
    hence the bounded retry rather than a single attempt.
    """
    e = ctx.client("ec2", region=region)
    end = time.monotonic() + 300.0
    while True:
        try:
            e.delete_security_group(GroupId=gid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code == "DependencyViolation" and time.monotonic() < end:
                time.sleep(10)
                continue
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
