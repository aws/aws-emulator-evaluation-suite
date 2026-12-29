"""create-cluster-deleted-parameter-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-deleted-parameter-group-rejected"
GROUP = "validation"
SERVICES = ["dax"]

_NODE_TYPE = "dax.t3.small"
_TAG = [{"Key": "sim2real", "Value": "create-cluster-deleted-parameter-group-rejected"}]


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


def _parameter_group(ctx, dax):
    name = ctx.unique_name("sim2real-daxpg-")
    dax.create_parameter_group(ParameterGroupName=name, Description="sim2real parameter group")

    def _delete():
        try:
            dax.delete_parameter_group(ParameterGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterGroupNotFoundFault":
                raise

    ctx.on_cleanup(_delete)
    return name


def _parameter_names(call, **request):
    """Every ParameterName one Describe*Parameters call lists, across its pages, in listed order."""
    names, token = [], None
    while True:
        page = call(**request, **({"NextToken": token} if token else {}))
        names += [p.get("ParameterName") for p in page["Parameters"]]
        token = page.get("NextToken")
        if not token:
            return names


def _until_group_gone(dax, name, budget_s):
    """Polls DescribeParameterGroups until the deleted group is no longer found; returns its (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            dax.describe_parameter_groups(ParameterGroupNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ParameterGroupNotFoundFault":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"parameter group {name!r} still described {budget_s}s after its delete")
        time.sleep(2)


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
    """Once a parameter group is deleted, CreateCluster naming it fails with ParameterGroupNotFoundFault
    and creates no cluster, and DescribeParameters for it fails too, though both reads served it before.
    """
    dax = ctx.client("dax")
    common = {"IamRoleArn": _service_role(ctx), "SubnetGroupName": _subnet_group(ctx, dax)}
    group = _parameter_group(ctx, dax)

    described = dax.describe_parameter_groups(ParameterGroupNames=[group])["ParameterGroups"]
    assert [g["ParameterGroupName"] for g in described] == [group], f"DescribeParameterGroups gave {described!r}"
    names = _parameter_names(dax.describe_parameters, ParameterGroupName=group)
    defaults = _parameter_names(dax.describe_default_parameters)
    assert defaults and all(isinstance(n, str) and n for n in defaults), f"default parameter names {defaults!r}"
    assert sorted(names) == sorted(defaults), (
        f"DescribeParameters for the new group named {names!r}, the defaults are {defaults!r}"
    )

    dax.delete_parameter_group(ParameterGroupName=group)
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 120.0))
    got = _until_group_gone(dax, group, budget)
    assert got == ("ParameterGroupNotFoundFault", "Parameter Group not found."), (
        f"DescribeParameterGroups said {got!r}"
    )

    cluster = ctx.unique_name("sim2real-")
    got = _once_role_assumable(
        lambda: _create(ctx, dax, cluster, ParameterGroupName=group, **common),
        "ParameterGroupNotFoundFault",
    )
    assert got == ("ParameterGroupNotFoundFault", f"ParameterGroup not found: {group}"), f"CreateCluster said {got!r}"

    got = _refusal(lambda: dax.describe_clusters(ClusterNames=[cluster]), "ClusterNotFoundFault")
    assert got == ("ClusterNotFoundFault", f"Cluster {cluster} not found."), f"DescribeClusters said {got!r}"
    assert cluster not in _listed_clusters(dax), f"the refused request left cluster {cluster!r} listed"

    got = _refusal(lambda: dax.describe_parameters(ParameterGroupName=group), "ParameterGroupNotFoundFault")
    assert got == ("ParameterGroupNotFoundFault", f"CacheParameterGroupnot found: {group}"), (
        f"DescribeParameters said {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
