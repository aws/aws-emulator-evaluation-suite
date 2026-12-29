"""create-cluster-name-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-name-pattern-rejected"
GROUP = "validation"
SERVICES = ["dax"]

_NODE_TYPE = "dax.t3.small"
_TAG = [{"Key": "sim2real", "Value": "create-cluster-name-pattern-rejected"}]
_BAD_NAME = (
    "Cluster ID specified is not a valid identifier. Identifiers must begin with a letter; "
    "must contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or "
    "contain two consecutive hyphens."
)


def _refusal(fn, code):
    """The (code, message) ``fn`` is refused with; another code or an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        got = exc.response["Error"]["Code"]
        if got != code:
            raise AssertionError(f"expected {code}, got {got}") from exc
        return got, exc.response["Error"]["Message"]
    raise AssertionError(f"expected {code}, but the call succeeded: {result!r}")


def _listed_clusters(dax):
    names, token = set(), None
    while True:
        page = dax.describe_clusters(**({"NextToken": token} if token else {}))
        names |= {c["ClusterName"] for c in page["Clusters"]}
        token = page.get("NextToken")
        if not token:
            return names


def _poll(read, done, deadline, what):
    """Reads until ``done`` holds for the read; raises once ``deadline`` passes."""
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


def _remove_if_accepted(dax, name):
    """Deletes the cluster a wrongly accepted request made, once it is deletable, and waits it out."""
    stored = name.lower()
    if stored not in _listed_clusters(dax):
        return
    deadline = time.monotonic() + 780
    _poll(
        lambda: dax.describe_clusters(ClusterNames=[stored])["Clusters"][0]["Status"],
        lambda status: status == "available",
        deadline,
        f"cluster {stored!r} never became deletable",
    )
    dax.delete_cluster(ClusterName=stored)
    _poll(lambda: _listed_clusters(dax), lambda names: stored not in names, deadline,
          f"cluster {stored!r} still listed after its delete")


def _service_role(ctx):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-daxrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "dax.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]

    def _delete():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_delete)
    return arn


def _subnet_group(ctx, dax):
    name = ctx.unique_name("sim2real-daxsng-")
    dax.create_subnet_group(SubnetGroupName=name, SubnetIds=ctx.network().subnet_ids[:2])

    def _delete():
        try:
            dax.delete_subnet_group(SubnetGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "SubnetGroupNotFoundFault":
                raise

    ctx.on_cleanup(_delete)
    return name


def _create(ctx, dax, name, **extra):
    """One CreateCluster request, with the removal of anything it might create registered first."""
    ctx.on_cleanup(lambda n=name: _remove_if_accepted(dax, n))
    return dax.create_cluster(ClusterName=name, NodeType=_NODE_TYPE, ReplicationFactor=1, Tags=_TAG, **extra)


def _once_role_assumable(call, code):
    """A new role is refused with InvalidParameterValueException until DAX can assume it."""
    for attempt in range(10):
        try:
            result = call()
        except ClientError as exc:
            got = exc.response["Error"]["Code"]
            if got == code:
                return got, exc.response["Error"]["Message"]
            if got == "InvalidParameterValueException" and attempt < 9:
                time.sleep(min(2 * 2**attempt, 15))
                continue
            raise AssertionError(f"expected {code}, got {got}") from exc
        raise AssertionError(f"expected {code}, but the call succeeded: {result!r}")
    raise AssertionError("no attempt was made")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a name that starts with a digit, ends with a hyphen or holds two hyphens
    in a row and creates no cluster, while a legal name in the same request passes name validation.
    """
    dax = ctx.client("dax")
    common = {"IamRoleArn": _service_role(ctx), "SubnetGroupName": _subnet_group(ctx, dax)}
    tail = ctx.unique_name("")[:8]
    absent_group = ctx.unique_name("sim2real-nopg-")

    legal = f"sim2real-{tail}"
    got = _once_role_assumable(
        lambda: _create(ctx, dax, legal, ParameterGroupName=absent_group, **common),
        "ParameterGroupNotFoundFault",
    )
    assert got == ("ParameterGroupNotFoundFault", f"ParameterGroup not found: {absent_group}"), (
        f"the legal name {legal!r} was not carried on to the parameter group lookup: {got!r}"
    )

    bad_names = (f"7sim2real{tail}", f"sim2real-{tail}-", f"sim2real--{tail}")
    for bad in bad_names:
        got = _refusal(lambda n=bad: _create(ctx, dax, n, **common), "InvalidParameterValueException")
        assert got == ("InvalidParameterValueException", _BAD_NAME), f"name {bad!r} was refused with {got!r}"

    listed = _listed_clusters(dax)
    made = sorted(n for n in (legal, *bad_names) if n.lower() in listed)
    assert not made, f"refused CreateCluster requests left clusters behind: {made!r}"

    got = _refusal(lambda: dax.describe_clusters(ClusterNames=[legal]), "ClusterNotFoundFault")
    assert got == ("ClusterNotFoundFault", f"Cluster {legal} not found."), f"DescribeClusters said {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
