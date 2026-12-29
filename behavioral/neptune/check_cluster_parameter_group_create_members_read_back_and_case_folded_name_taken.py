"""cluster-parameter-group-create-members-read-back-and-case-folded-name-taken."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-parameter-group-create-members-read-back-and-case-folded-name-taken"
GROUP = "representation"
SERVICES = ["neptune"]

_FAMILY = "neptune1.4"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _own_groups(neptune, name: str) -> list[dict]:
    """The groups named ``name`` across every page of the unfiltered listing."""
    out = []
    for page in neptune.get_paginator("describe_db_cluster_parameter_groups").paginate():
        out.extend(g for g in page["DBClusterParameterGroups"]
                   if g["DBClusterParameterGroupName"] == name)
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """DescribeDBClusterParameterGroups returns the name, family and description the create set,
    the name folded to lower case, so a second create differing only in case is refused.
    """
    neptune = ctx.client("neptune")
    stored = ctx.unique_name("sim2real-nptcpg-").lower()
    sent = "SIM2REAL" + stored[len("sim2real"):]
    description = f"Cluster group for {_FAMILY}; members read back"

    created = neptune.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=sent, DBParameterGroupFamily=_FAMILY, Description=description,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterParameterGroup"]
    ctx.on_cleanup(_teardown(
        lambda n=stored: neptune.delete_db_cluster_parameter_group(DBClusterParameterGroupName=n),
        "DBParameterGroupNotFound"))

    want = {"DBClusterParameterGroupName": stored, "DBParameterGroupFamily": _FAMILY,
            "Description": description}
    assert {k: created.get(k) for k in want} == want, f"create answered {created!r}, expected {want!r}"

    direct = neptune.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=sent)["DBClusterParameterGroups"]
    assert [{k: g.get(k) for k in want} for g in direct] == [want], (
        f"describe by the name as sent returned {direct!r}, expected one group {want!r}"
    )
    assert direct[0]["DBClusterParameterGroupArn"] == created["DBClusterParameterGroupArn"], (
        f"describe ARN {direct[0]['DBClusterParameterGroupArn']!r} differs from create's "
        f"{created['DBClusterParameterGroupArn']!r}"
    )
    arn_tail = f":{ctx.account}:cluster-pg:{stored}"
    assert created["DBClusterParameterGroupArn"].endswith(arn_tail), (
        f"ARN {created['DBClusterParameterGroupArn']!r} does not end with {arn_tail!r}"
    )

    listed = _own_groups(neptune, stored)
    assert [{k: g.get(k) for k in want} for g in listed] == [want], (
        f"the unfiltered listing held {listed!r} for {stored!r}, expected one {want!r}"
    )

    user_set = []
    for page in neptune.get_paginator("describe_db_cluster_parameters").paginate(
        DBClusterParameterGroupName=stored, Source="user"
    ):
        user_set.extend(page["Parameters"])
    assert user_set == [], f"a fresh cluster group already holds user parameters {user_set!r}"

    got = _refusal(lambda: neptune.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=stored, DBParameterGroupFamily="neptune1.3",
        Description="second create under the lower-case name",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    expected = ("DBParameterGroupAlreadyExists", f"Parameter group {stored} already exists")
    assert got == expected, f"a create under the case-folded name gave {got!r}, expected {expected!r}"

    after = neptune.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=stored)["DBClusterParameterGroups"]
    assert [{k: g.get(k) for k in want} for g in after] == [want], (
        f"the refused create changed the group: {after!r}, expected {want!r}"
    )

    neptune.delete_db_cluster_parameter_group(DBClusterParameterGroupName=stored)
    gone = _refusal(lambda: neptune.describe_db_cluster_parameter_groups(
        DBClusterParameterGroupName=sent))
    gone_want = ("DBParameterGroupNotFound", f"DBClusterParameterGroup not found: {stored}")
    assert gone == gone_want, f"describe after the delete gave {gone!r}, expected {gone_want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
