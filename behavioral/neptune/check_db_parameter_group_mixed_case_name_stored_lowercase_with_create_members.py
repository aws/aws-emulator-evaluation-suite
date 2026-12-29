"""db-parameter-group-mixed-case-name-stored-lowercase-with-create-members."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "db-parameter-group-mixed-case-name-stored-lowercase-with-create-members"
GROUP = "representation"
SERVICES = ["neptune"]

_FAMILY_A = "neptune1.4"
_FAMILY_B = "neptune1.3"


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


def _mixed_case(name: str) -> str:
    """``name`` with every letter after the leading prefix upper-cased."""
    head, _, tail = name.partition("-")
    return f"{head}-{tail.upper()}"


def _listed(neptune, name: str) -> list[dict]:
    """Every group named ``name`` across all pages of the unfiltered listing."""
    found = []
    for page in neptune.get_paginator("describe_db_parameter_groups").paginate():
        found.extend(g for g in page["DBParameterGroups"] if g["DBParameterGroupName"] == name)
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A DB parameter group created under a mixed-case name is stored in lower case, and each read
    returns the family and description its own create set; a fresh group holds no user parameters.
    """
    neptune = ctx.client("neptune")
    base_a = ctx.unique_name("sim2real-nptpgcase-a-").lower()
    base_b = ctx.unique_name("sim2real-nptpgcase-b-").lower()
    sent_a = _mixed_case(base_a)
    desc_a = f"Group A, family {_FAMILY_A}: describe round trip"
    desc_b = f"group b / family {_FAMILY_B} = second create"

    created_a = neptune.create_db_parameter_group(
        DBParameterGroupName=sent_a, DBParameterGroupFamily=_FAMILY_A, Description=desc_a,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBParameterGroup"]
    ctx.on_cleanup(_teardown(
        lambda n=base_a: neptune.delete_db_parameter_group(DBParameterGroupName=n),
        "DBParameterGroupNotFound"))
    created_b = neptune.create_db_parameter_group(
        DBParameterGroupName=base_b, DBParameterGroupFamily=_FAMILY_B, Description=desc_b,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBParameterGroup"]
    ctx.on_cleanup(_teardown(
        lambda n=base_b: neptune.delete_db_parameter_group(DBParameterGroupName=n),
        "DBParameterGroupNotFound"))

    assert sent_a != base_a, f"the mixed-case name {sent_a!r} has no upper-case letter"
    assert created_a["DBParameterGroupName"] == base_a, (
        f"create answered name {created_a['DBParameterGroupName']!r} for {sent_a!r}, "
        f"expected the lower-case {base_a!r}"
    )

    by_upper = neptune.describe_db_parameter_groups(DBParameterGroupName=sent_a)["DBParameterGroups"]
    by_lower = neptune.describe_db_parameter_groups(DBParameterGroupName=base_a)["DBParameterGroups"]
    assert by_upper == by_lower, (
        f"lookup by {sent_a!r} gave {by_upper!r}, lookup by {base_a!r} gave {by_lower!r}"
    )
    assert len(by_lower) == 1, f"a lookup by name returned {len(by_lower)} groups: {by_lower!r}"
    got_a = by_lower[0]
    want_a = {"DBParameterGroupName": base_a, "DBParameterGroupFamily": _FAMILY_A,
              "Description": desc_a}
    assert {k: got_a.get(k) for k in want_a} == want_a, (
        f"describe returned {got_a!r}, expected the members {want_a!r}"
    )
    assert got_a["DBParameterGroupArn"] == created_a["DBParameterGroupArn"], (
        f"describe ARN {got_a['DBParameterGroupArn']!r} differs from create's "
        f"{created_a['DBParameterGroupArn']!r}"
    )
    want_arn_tail = f":{ctx.account}:pg:{base_a}"
    assert got_a["DBParameterGroupArn"].endswith(want_arn_tail), (
        f"ARN {got_a['DBParameterGroupArn']!r} does not end with {want_arn_tail!r}"
    )

    listed_b = _listed(neptune, base_b)
    want_b = {"DBParameterGroupName": base_b, "DBParameterGroupFamily": _FAMILY_B,
              "Description": desc_b, "DBParameterGroupArn": created_b["DBParameterGroupArn"]}
    assert [{k: g.get(k) for k in want_b} for g in listed_b] == [want_b], (
        f"the unfiltered listing held {listed_b!r} for {base_b!r}, expected one {want_b!r}"
    )
    listed_upper = _listed(neptune, sent_a)
    assert listed_upper == [], (
        f"the listing holds a group under the mixed-case name {sent_a!r}: {listed_upper!r}"
    )

    for name in (base_a, base_b):
        user_params = []
        for page in neptune.get_paginator("describe_db_parameters").paginate(
            DBParameterGroupName=name, Source="user"
        ):
            user_params.extend(page["Parameters"])
        assert user_params == [], f"fresh group {name!r} already holds user parameters {user_params!r}"

    neptune.delete_db_parameter_group(DBParameterGroupName=sent_a)
    got = _refusal(lambda: neptune.describe_db_parameter_groups(DBParameterGroupName=base_a))
    want = ("DBParameterGroupNotFound", f"DBParameterGroup not found: {base_a}")
    assert got == want, f"describe after a delete by the mixed-case name gave {got!r}, expected {want!r}"
    still_b = neptune.describe_db_parameter_groups(DBParameterGroupName=base_b)["DBParameterGroups"]
    assert [g["DBParameterGroupFamily"] for g in still_b] == [_FAMILY_B], (
        f"deleting group A changed group B: {still_b!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
