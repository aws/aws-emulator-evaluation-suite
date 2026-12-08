"""create-tags-past-fifty-per-resource-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-past-fifty-per-resource-rejected"
GROUP = "tagging"
SERVICES = ["redshift"]

_LIMIT = 50


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(delete, *gone_codes):
    """A cleanup that runs ``delete()`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _tag_map(rs, arn):
    pages = rs.get_paginator("describe_tags").paginate(ResourceName=arn)
    return {t["Tag"]["Key"]: t["Tag"]["Value"] for page in pages for t in page["TaggedResources"]}


def _until_tags(rs, arn, want, budget_s=60.0):
    """Poll DescribeTags on ``arn`` until it lists exactly ``want``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(rs, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeTags settled on {len(seen)} tags {seen!r}, expected {want!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource holds at most 50 tags: filling it to 50 and overwriting a held key succeed, while a
    51st key is refused with TagLimitExceededFault and leaves the 50 stored tags as they were.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateTags.html
    """
    rs = ctx.client("redshift")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    group = ctx.unique_name("sim2real-taglimit-pg-")
    rs.create_cluster_parameter_group(
        ParameterGroupName=group,
        ParameterGroupFamily="redshift-1.0",
        Description="tag limit subject",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group),
        "ClusterParameterGroupNotFound",
    ))
    arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:parametergroup:{group}"

    fill = {f"k{i:02d}": f"v{i}" for i in range(1, _LIMIT)}
    rs.create_tags(ResourceName=arn, Tags=[{"Key": k, "Value": v} for k, v in fill.items()])
    full = _until_tags(rs, arn, {"sim2real": CHECK, **fill})
    assert len(full) == _LIMIT, f"after filling, the group holds {len(full)} tags, expected {_LIMIT}"

    # Overwriting a key already held does not add a tag, so it is accepted at the limit.
    rs.create_tags(ResourceName=arn, Tags=[{"Key": "k01", "Value": "rewritten"}])
    expected = {**full, "k01": "rewritten"}
    _until_tags(rs, arn, expected)

    got = _refusal(lambda: rs.create_tags(ResourceName=arn, Tags=[{"Key": "k50", "Value": "one-too-many"}]))
    want = (
        "TagLimitExceededFault",
        f"Maximum of {_LIMIT} tags are allowed per resource. The requested total will be {_LIMIT + 1}",
    )
    assert got == want, f"a 51st tag key gave {got!r}, expected {want!r}"

    stored = _tag_map(rs, arn)
    assert stored == expected, (
        f"the refused CreateTags changed the stored tags: {len(stored)} held, "
        f"added {sorted(set(stored) - set(expected))!r}"
    )

    # Freeing one slot makes the identical 51st-key request fit.
    rs.delete_tags(ResourceName=arn, TagKeys=["k49"])
    rs.create_tags(ResourceName=arn, Tags=[{"Key": "k50", "Value": "one-too-many"}])
    freed = {k: v for k, v in expected.items() if k != "k49"}
    final = _until_tags(rs, arn, {**freed, "k50": "one-too-many"})
    assert len(final) == _LIMIT, f"after freeing a slot and retrying, {len(final)} tags are held"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
