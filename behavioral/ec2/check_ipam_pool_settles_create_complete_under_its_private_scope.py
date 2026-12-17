"""ipam-pool-settles-create-complete-under-its-private-scope."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipam-pool-settles-create-complete-under-its-private-scope"
GROUP = "ipam"
SERVICES = ["ec2"]


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _settle(read, done, what, budget_s=240.0):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {seen!r}")
        time.sleep(2)


def _ipam_state(ec2, ipam_id):
    try:
        rows = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamId.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _delete_ipam(ec2, ipam_id):
    try:
        ec2.delete_ipam(IpamId=ipam_id, Cascade=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamId.NotFound":
            raise
    _settle(lambda: _ipam_state(ec2, ipam_id), lambda s: s in ("gone", "delete-complete"), "IPAM deletion")


def _pools_in_scope(ec2, scope_id):
    found, token = {}, None
    while True:
        kw = {"Filters": [{"Name": "ipam-scope-id", "Values": [scope_id]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_ipam_pools(**kw)
        found.update({p["IpamPoolId"]: p for p in page["IpamPools"]})
        token = page.get("NextToken")
        if not token:
            return found


def _pool_state(ec2, pool_id):
    try:
        rows = ec2.describe_ipam_pools(IpamPoolIds=[pool_id])["IpamPools"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidIpamPoolId.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _delete_pool(ec2, pool_id):
    try:
        ec2.delete_ipam_pool(IpamPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidIpamPoolId.NotFound":
            raise
    _settle(lambda: _pool_state(ec2, pool_id), lambda s: s in ("gone", "delete-complete"), "pool deletion")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "resource:account-singleton:ec2-ipam")
def run(ctx) -> None:
    """A pool made in an IPAM's private default scope reaches create-complete in DescribeIpamPools under
    that scope with depth 1, its own settings and no locale; once deleted, reads and modifies by id fail
    InvalidIpamPoolId.NotFound and the scope no longer lists it.

    Reference: https://docs.aws.amazon.com/vpc/latest/ipam/create-top-ipam.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ipampool-")

    ipam = ec2.create_ipam(Description=name, Tier="advanced",
                           OperatingRegions=[{"RegionName": ctx.region}], TagSpecifications=_labels("ipam", name))["Ipam"]
    ipam_id = ipam["IpamId"]
    ctx.on_cleanup(lambda: _delete_ipam(ec2, ipam_id))
    private_scope, public_scope = ipam["PrivateDefaultScopeId"], ipam["PublicDefaultScopeId"]
    assert ipam_id.startswith("ipam-") and not ipam_id.startswith("ipam-scope-"), (
        f"CreateIpam returned IpamId of shape {ipam_id[:5]!r}, expected ipam-<hex>")
    for field, value in (("PrivateDefaultScopeId", private_scope), ("PublicDefaultScopeId", public_scope)):
        assert value.startswith("ipam-scope-") and len(value) > len("ipam-scope-"), (
            f"CreateIpam returned {field} of shape {value[:11]!r}, expected ipam-scope-<hex>")
    assert private_scope != public_scope, "CreateIpam returned one id for both default scopes"
    _settle(lambda: _ipam_state(ec2, ipam_id), lambda s: s == "create-complete", "IPAM creation")
    ipam_arn = ec2.describe_ipams(IpamIds=[ipam_id])["Ipams"][0]["IpamArn"]
    scope = ec2.describe_ipam_scopes(IpamScopeIds=[private_scope])["IpamScopes"][0]
    scope_arn, scope_type = scope["IpamScopeArn"], scope["IpamScopeType"]

    pool = ec2.create_ipam_pool(
        IpamScopeId=private_scope, AddressFamily="ipv4", Description=name,
        AllocationMinNetmaskLength=20, AllocationMaxNetmaskLength=26, AllocationDefaultNetmaskLength=24,
        TagSpecifications=_labels("ipam-pool", name))["IpamPool"]
    pool_id = pool["IpamPoolId"]
    ctx.on_cleanup(lambda: _delete_pool(ec2, pool_id))
    assert pool_id.startswith("ipam-pool-"), f"CreateIpamPool returned an id of shape {pool_id[:10]!r}"

    _settle(lambda: _pool_state(ec2, pool_id), lambda s: s == "create-complete", "pool creation")
    listed = _pools_in_scope(ec2, private_scope)
    assert pool_id in listed, f"the scope's pool listing holds {len(listed)} pool(s), not the created one"
    row = listed[pool_id]
    got = {k: row.get(k) for k in ("State", "IpamScopeType", "PoolDepth", "AddressFamily",
                                   "Description", "AllocationMinNetmaskLength",
                                   "AllocationMaxNetmaskLength", "AllocationDefaultNetmaskLength")}
    want = {"State": "create-complete", "IpamScopeType": scope_type, "PoolDepth": 1,
            "AddressFamily": "ipv4", "Description": name, "AllocationMinNetmaskLength": 20,
            "AllocationMaxNetmaskLength": 26, "AllocationDefaultNetmaskLength": 24}
    assert got == want, f"DescribeIpamPools reads {got!r}, expected {want!r} (scope type as its scope reads)"
    assert row.get("Locale") in (None, "None"), (
        f"a pool created without Locale reads Locale {row.get('Locale')!r}, expected it absent or 'None'")
    assert (row["IpamScopeArn"], row["IpamArn"]) == (scope_arn, ipam_arn), (
        f"the pool reads scope ARN match {row['IpamScopeArn'] == scope_arn!r}, "
        f"IPAM ARN match {row['IpamArn'] == ipam_arn!r}")
    public = _pools_in_scope(ec2, public_scope)
    assert pool_id not in public, "the private-scope pool also lists under the public default scope"

    ec2.delete_ipam_pool(IpamPoolId=pool_id)
    _settle(lambda: _pool_state(ec2, pool_id), lambda st: st == "gone", "pool deletion")
    code, message = _refusal(lambda: ec2.describe_ipam_pools(IpamPoolIds=[pool_id]))
    assert code == "InvalidIpamPoolId.NotFound", f"reading the deleted pool by id answered {code!r}"
    assert message == f"The IPAM pool ({pool_id}) does not exist.", f"the read's message was {message!r}"
    code, message = _refusal(lambda: ec2.modify_ipam_pool(IpamPoolId=pool_id, Description=f"{name}-renamed"))
    assert code == "InvalidIpamPoolId.NotFound", f"modifying the deleted pool answered {code!r}"
    assert message == f"The ipam-pool ID '{pool_id}' does not exist", f"the modify's message was {message!r}"
    remaining = _settle(lambda: _pools_in_scope(ec2, private_scope), lambda m: pool_id not in m,
                        "the scope listing after deletion")
    assert pool_id not in remaining, "the deleted pool still lists under its scope"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
