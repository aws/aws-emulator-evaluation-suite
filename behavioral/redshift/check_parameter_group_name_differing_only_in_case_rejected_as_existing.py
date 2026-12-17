"""parameter-group-name-differing-only-in-case-rejected-as-existing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-name-differing-only-in-case-rejected-as-existing"
GROUP = "parameter-group"
SERVICES = ["redshift"]

_FAMILY = "redshift-2.0"
_GONE = "ClusterParameterGroupNotFound"
_DUP_HEAD = "Parameter group "
_DUP_TAIL = " already exists"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _described(rs, name: str) -> dict:
    """The group Describe returns for ``name``, polled until it is visible."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return rs.describe_cluster_parameter_groups(ParameterGroupName=name)["ParameterGroups"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE or time.monotonic() > deadline:
                raise
        time.sleep(1)


def _gone(rs, name: str) -> None:
    """Poll until Describe answers not-found for ``name``."""
    deadline = time.monotonic() + 60
    while True:
        try:
            rs.describe_cluster_parameter_groups(ParameterGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        assert time.monotonic() < deadline, f"group {name!r} still described 60 s after its delete"
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A parameter group name is stored lower-cased, so creating one that differs from an existing
    group only in letter case is refused as a duplicate and leaves the first group as it was.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateClusterParameterGroup.html
    """
    rs = ctx.client("redshift")
    lower = ctx.unique_name("sim2real-pgdup-")
    upper = lower.upper()
    tag = [{"Key": "sim2real", "Value": CHECK}]

    rs.create_cluster_parameter_group(
        ParameterGroupName=lower, ParameterGroupFamily=_FAMILY, Description="original", Tags=tag
    )
    ctx.on_cleanup(_teardown(lambda: rs.delete_cluster_parameter_group(ParameterGroupName=lower), _GONE))
    assert _described(rs, lower)["Description"] == "original", "the first group did not read back"

    def second_create():
        return rs.create_cluster_parameter_group(
            ParameterGroupName=upper, ParameterGroupFamily=_FAMILY, Description="impostor", Tags=tag
        )

    code, message = _refusal(second_create)
    assert code == "ClusterParameterGroupAlreadyExists", (
        f"the upper-cased create answered code {code!r}, expected 'ClusterParameterGroupAlreadyExists'"
    )
    named = message.removeprefix(_DUP_HEAD).removesuffix(_DUP_TAIL)
    assert message == f"{_DUP_HEAD}{named}{_DUP_TAIL}" and named and named == named.lower(), (
        f"the duplicate-name message has {len(message)} characters and is not "
        f"{_DUP_HEAD!r} + one lower-case name + {_DUP_TAIL!r}"
    )

    kept = _described(rs, lower)
    assert kept["Description"] == "original", (
        f"after the refused create the group's description is {kept['Description']!r}, not 'original'"
    )

    rs.delete_cluster_parameter_group(ParameterGroupName=lower)
    _gone(rs, lower)
    made = second_create()["ClusterParameterGroup"]
    assert made["ParameterGroupName"] == lower, (
        f"the upper-cased create, once the name was free, made {made['ParameterGroupName']!r}"
    )
    assert _described(rs, lower)["Description"] == "impostor", "the re-created group did not read back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
