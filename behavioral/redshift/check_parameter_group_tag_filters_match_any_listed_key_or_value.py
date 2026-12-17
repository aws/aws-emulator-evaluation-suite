"""parameter-group-tag-filters-match-any-listed-key-or-value."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-tag-filters-match-any-listed-key-or-value"
GROUP = "parameter-group"
SERVICES = ["redshift"]

_FAMILY = "redshift-2.0"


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


def _matching(rs, own: set[str], **filters) -> set[str]:
    """Names of the check's own groups that a filtered, fully paged Describe returns."""
    pages = rs.get_paginator("describe_cluster_parameter_groups").paginate(**filters)
    return {g["ParameterGroupName"] for p in pages for g in p["ParameterGroups"]} & own


def _settled(rs, own: set[str], want: set[str], **filters) -> set[str]:
    """Poll a filtered Describe until it returns ``want`` (writes may show late); else the last answer."""
    deadline = time.monotonic() + 60
    while True:
        got = _matching(rs, own, **filters)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeClusterParameterGroups' TagKeys returns groups holding any listed key, TagValues any
    listed value, and both together the groups carrying a listed key with a listed value.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusterParameterGroups.html
    """
    rs = ctx.client("redshift")
    run_id = uuid.uuid4().hex[:8]
    key_a, key_b = f"tier-{run_id}", f"owner-{run_id}"
    val_x, val_y = f"gold-{run_id}", f"silver-{run_id}"
    layout = {
        "first": {key_a: val_x},
        "second": {key_b: val_y},
        "third": {key_a: val_y},
    }

    names: dict[str, str] = {}
    for role, pairs in layout.items():
        name = ctx.unique_name(f"sim2real-pgtag-{role}-")
        rs.create_cluster_parameter_group(
            ParameterGroupName=name,
            ParameterGroupFamily=_FAMILY,
            Description=f"tag filter subject {role}",
            Tags=[{"Key": "sim2real", "Value": CHECK}]
            + [{"Key": k, "Value": v} for k, v in pairs.items()],
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: rs.delete_cluster_parameter_group(ParameterGroupName=n),
            "ClusterParameterGroupNotFound",
        ))
        names[role] = name
    own = set(names.values())
    first, second, third = names["first"], names["second"], names["third"]

    cases = [
        ({"TagKeys": [key_a]}, {first, third}),
        ({"TagKeys": [key_a, key_b]}, {first, second, third}),
        ({"TagValues": [val_y]}, {second, third}),
        ({"TagValues": [val_x, val_y]}, {first, second, third}),
        ({"TagKeys": [key_a], "TagValues": [val_x]}, {first}),
        ({"TagKeys": [key_b], "TagValues": [val_x]}, set()),
        ({"TagKeys": [key_b], "TagValues": [val_x, val_y]}, {second}),
        ({"TagKeys": [key_a, key_b], "TagValues": [val_x, val_y]}, {first, second, third}),
    ]
    for filters, want in cases:
        got = _settled(rs, own, want, **filters)
        assert got == want, (
            f"filter {sorted(filters)} returned {sorted(n.split('-')[2] for n in got)}, "
            f"expected {sorted(n.split('-')[2] for n in want)}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
