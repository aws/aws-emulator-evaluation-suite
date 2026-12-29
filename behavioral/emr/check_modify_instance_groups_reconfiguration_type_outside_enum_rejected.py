"""modify-instance-groups-reconfiguration-type-outside-enum-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-groups-reconfiguration-type-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["emr"]

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_YARN_OVERRIDE = [
    {"Classification": "yarn-site", "Properties": {"yarn.nodemanager.vmem-check-enabled": "false"}}
]


def _unused_id(seed: str, prefix: str) -> str:
    """A well-formed EMR id (prefix plus 13 base-32 characters) that names nothing in the account."""
    digest = hashlib.sha256(seed.encode()).digest()
    return prefix + "".join(_ALPHABET[b % 32] for b in digest[:13])


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"ModifyInstanceGroups was expected to be refused, but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceGroups refuses a ReconfigurationType other than MERGE or OVERWRITE with a
    ValidationException before it looks up the cluster, while MERGE and OVERWRITE pass validation.
    """
    emr = ctx.client("emr")
    seed = ctx.unique_name("sim2real-emr-reconf-")
    cluster_id = _unused_id(seed, "j-")
    group_id = _unused_id(seed + "-group", "ig-")

    def modify(reconfiguration_type: str):
        return emr.modify_instance_groups(
            ClusterId=cluster_id,
            InstanceGroups=[{
                "InstanceGroupId": group_id,
                "ReconfigurationType": reconfiguration_type,
                "Configurations": _YARN_OVERRIDE,
            }],
        )

    # The legal neighbours pass member validation and reach the cluster lookup.
    unknown_cluster = ("ValidationException", f"Cluster id '{cluster_id}' is not valid.")
    for allowed in ("MERGE", "OVERWRITE"):
        got = _refusal(lambda v=allowed: modify(v))
        assert got == unknown_cluster, (
            f"ReconfigurationType {allowed!r} on an unknown cluster should fail the cluster lookup "
            f"with {unknown_cluster!r}, got {got!r}"
        )

    for outside in ("REPLACE", "merge"):
        got = _refusal(lambda v=outside: modify(v))
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{outside}' at "
            "'instanceGroups.1.member.reconfigurationType' failed to satisfy constraint: "
            "Member must satisfy enum value set: [OVERWRITE, MERGE]",
        )
        assert got == expected, (
            f"ReconfigurationType {outside!r} should be refused by member validation with "
            f"{expected!r}, got {got!r}"
        )

    # The refused requests changed nothing: the cluster id still names no cluster.
    got = _refusal(lambda: emr.describe_cluster(ClusterId=cluster_id))
    assert got == ("InvalidRequestException", f"Cluster id '{cluster_id}' is not valid."), (
        f"DescribeCluster on the unused cluster id returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
