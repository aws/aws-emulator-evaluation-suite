"""delete-public-ipv4-pool-returns-true-and-a-repeat-delete-is-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-public-ipv4-pool-returns-true-and-a-repeat-delete-is-rejected"
GROUP = "public-ipv4-pools"
SERVICES = ["ec2"]


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _pool(ec2, pool_id):
    """The pool as DescribePublicIpv4Pools reports it, or None while it answers not-found."""
    try:
        pools = ec2.describe_public_ipv4_pools(PoolIds=[pool_id])["PublicIpv4Pools"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidPublicIpv4PoolID.NotFound":
            return None
        raise
    return pools[0] if pools else None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting an empty public IPv4 pool answers ReturnValue true and the pool stops resolving,
    while deleting that pool id again is refused as not found rather than answering true twice.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeletePublicIpv4Pool.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-pubv4-")
    pool_id = ec2.create_public_ipv4_pool(
        TagSpecifications=[{"ResourceType": "ipv4pool-ec2",
                            "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}],
    )["PoolId"]
    assert re.fullmatch(r"ipv4pool-ec2-[0-9a-f]{17}", pool_id or ""), (
        f"CreatePublicIpv4Pool returned a PoolId of {len(pool_id or '')} characters, "
        "not ipv4pool-ec2- and 17 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_public_ipv4_pool(PoolId=pool_id),
                             "InvalidPublicIpv4Pool.NotFound"))

    deadline = time.monotonic() + 60
    while (pool := _pool(ec2, pool_id)) is None:
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {pool_id!r} never became visible to DescribePublicIpv4Pools")
        time.sleep(2)
    tag_values = {t["Key"]: t["Value"] for t in pool.get("Tags", [])}
    assert tag_values.get("sim2real") == label, f"the pool carries tags {tag_values!r}"
    assert pool.get("TotalAddressCount") == 0, (
        f"a pool with no provisioned CIDR reports TotalAddressCount {pool.get('TotalAddressCount')!r}"
    )

    deleted = ec2.delete_public_ipv4_pool(PoolId=pool_id)
    assert deleted.get("ReturnValue") is True, (
        f"DeletePublicIpv4Pool answered ReturnValue {deleted.get('ReturnValue')!r}, expected True"
    )

    gone = (
        "InvalidPublicIpv4PoolID.NotFound",
        f"The pool ID '{pool_id}' does not exist.",
    )
    deadline = time.monotonic() + 60
    while True:
        try:
            ec2.describe_public_ipv4_pools(PoolIds=[pool_id])
        except ClientError as exc:
            read = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {pool_id!r} still resolves after its delete answered true")
        time.sleep(2)
    assert read == gone, f"reading the deleted pool gave {read!r}, expected {gone!r}"

    # The delete names its not-found code without the "ID" the describe code carries.
    refused = ("InvalidPublicIpv4Pool.NotFound", f"The pool ID '{pool_id}' does not exist.")
    again = _refusal(lambda: ec2.delete_public_ipv4_pool(PoolId=pool_id))
    assert again == refused, f"deleting the pool a second time gave {again!r}, expected {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
