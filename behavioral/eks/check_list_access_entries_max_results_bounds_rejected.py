"""list-access-entries-max-results-bounds-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-access-entries-max-results-bounds-rejected"
GROUP = "pagination"
SERVICES = ["eks"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_BOUNDS_MESSAGE = "maxResults must be a number between 1 and 100."
_ACTIVE_CAP_S = 1500.0
_GONE_CAP_S = 900.0


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _trusting(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _new_role(ctx, iam, prefix: str, service: str) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trusting(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _delete_cluster(eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster no longer finds it."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _poll(lambda: _status(eks, name) is None, _GONE_CAP_S, f"cluster {name} deleted")


def _status(eks, name: str) -> str | None:
    """The cluster's status, or None once DescribeCluster no longer finds it."""
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _active(eks, name: str) -> bool:
    """True once the cluster is ACTIVE; a FAILED cluster raises at once rather than being awaited."""
    status = _status(eks, name)
    if status == "FAILED":
        raise AssertionError(f"cluster {name} reached FAILED while waiting for ACTIVE")
    return status == "ACTIVE"


def _poll(done, cap_s: float, what: str) -> None:
    """Read until ``done()``, backing off from 2 s to 30 s between reads, within ``cap_s``."""
    deadline = time.monotonic() + cap_s
    delay = 2.0
    while not done():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {cap_s:.0f}s")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _create_cluster(eks, **kw) -> None:
    """CreateCluster, retrying only while a new role is not yet assumable (IAM propagation)."""
    for attempt in range(8):
        try:
            eks.create_cluster(**kw)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 7):
                raise
        time.sleep(2 ** attempt)


def _entries(eks, cluster: str, size: int) -> tuple[list[str], int]:
    """Every access entry, paging at ``size``; also the largest page seen."""
    seen: list[str] = []
    largest = 0
    token = None
    for _ in range(50):
        kw = {"clusterName": cluster, "maxResults": size}
        if token:
            kw["nextToken"] = token
        page = eks.list_access_entries(**kw)
        largest = max(largest, len(page["accessEntries"]))
        seen.extend(page["accessEntries"])
        token = page.get("nextToken")
        if not token:
            return seen, largest
    raise AssertionError(f"paging at maxResults={size} did not end after {len(seen)} entries")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """ListAccessEntries on a live cluster serves maxResults 1 and 100 and refuses 0 and 101 with
    the bounds message; pages of one entry each join to the listing a 100-entry page returns.
    """
    # Client-side range validation would stop maxResults=0 before it is sent.
    eks = ctx.client("eks", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    cluster_role, cluster_role_arn = _new_role(ctx, iam, "sim2real-behav-eksle-", "eks.amazonaws.com")
    iam.attach_role_policy(RoleName=cluster_role, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=cluster_role, PolicyArn=_CLUSTER_POLICY),
        "NoSuchEntity"))
    _, principal_arn = _new_role(ctx, iam, "sim2real-behav-eksla-", "ec2.amazonaws.com")

    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"the shared network offers {len(subnets)} subnet(s); EKS needs two"
    cluster = ctx.unique_name("sim2real-behav-eksl-")
    ctx.on_cleanup(lambda: _delete_cluster(eks, cluster))
    _create_cluster(
        eks, name=cluster, roleArn=cluster_role_arn,
        resourcesVpcConfig={"subnetIds": subnets},
        accessConfig={"authenticationMode": "API",
                      "bootstrapClusterCreatorAdminPermissions": True},
        tags={"sim2real": CHECK},
    )
    _poll(lambda: _active(eks, cluster), _cap(ctx, _ACTIVE_CAP_S), f"cluster {cluster} ACTIVE")

    eks.create_access_entry(clusterName=cluster, principalArn=principal_arn,
                            tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: eks.delete_access_entry(clusterName=cluster, principalArn=principal_arn),
        "ResourceNotFoundException"))

    at_max, largest_at_max = _entries(eks, cluster, 100)
    assert principal_arn in at_max, f"the created entry is missing from maxResults=100: {at_max!r}"
    assert len(at_max) >= 2, (
        f"the cluster holds the creator's entry and the created one, maxResults=100 listed {at_max!r}"
    )
    assert largest_at_max == len(at_max), (
        f"{len(at_max)} entries fit one 100-entry page, yet the largest page held {largest_at_max}"
    )
    by_one, largest_by_one = _entries(eks, cluster, 1)
    assert largest_by_one == 1, f"maxResults=1 served a page of {largest_by_one} entries"
    assert sorted(by_one) == sorted(at_max), (
        f"pages of one joined to {sorted(by_one)!r}, the 100-entry page held {sorted(at_max)!r}"
    )

    for bad in (101, 0):
        got = _refusal(lambda n=bad: eks.list_access_entries(clusterName=cluster, maxResults=n))
        assert got == ("InvalidParameterException", _BOUNDS_MESSAGE), (
            f"maxResults={bad} answered {got!r}, expected "
            f"{('InvalidParameterException', _BOUNDS_MESSAGE)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
