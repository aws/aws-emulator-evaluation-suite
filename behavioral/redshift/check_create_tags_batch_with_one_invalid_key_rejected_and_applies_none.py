"""create-tags-batch-with-one-invalid-key-rejected-and-applies-none."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-tags-batch-with-one-invalid-key-rejected-and-applies-none"
GROUP = "tagging"
SERVICES = ["redshift"]

_FAMILY = "redshift-2.0"
_VALID = {"stage": "blue", "region-owner": "data-eng"}
_BAD_KEY = "build#number"
_BAD_KEY_MESSAGE = (
    "Tag keys may only contain unicode letters, digits, whitespace, or one of these symbols: "
    "_ . : / = + - @"
)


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


def _tag_set(rs, arn: str) -> dict[str, str]:
    """The resource's tags as DescribeTags lists them."""
    found = rs.describe_tags(ResourceName=arn)["TaggedResources"]
    return {t["Tag"]["Key"]: t["Tag"]["Value"] for t in found}


def _await_tags(rs, arn: str, want: dict[str, str]) -> dict[str, str]:
    """Poll DescribeTags until it lists ``want``; else the last answer."""
    deadline = time.monotonic() + 60
    while True:
        got = _tag_set(rs, arn)
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTags with one key outside the allowed characters is refused as a whole: none of the
    valid tags in the same request lands, and the request without the bad key applies them all.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/amazon-redshift-tagging.html
    """
    rs = ctx.client("redshift")
    name = ctx.unique_name("sim2real-pgbadtag-")
    base = {"sim2real": CHECK}
    rs.create_cluster_parameter_group(
        ParameterGroupName=name,
        ParameterGroupFamily=_FAMILY,
        Description="tag batch subject",
        Tags=[{"Key": k, "Value": v} for k, v in base.items()],
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_cluster_parameter_group(ParameterGroupName=name),
        "ClusterParameterGroupNotFound",
    ))
    arn = f"arn:aws:redshift:{ctx.region}:{ctx.account}:parametergroup:{name}"
    before = _await_tags(rs, arn, base)
    assert before == base, f"the new group lists tags {before!r}, expected {base!r}"

    batch = [{"Key": k, "Value": v} for k, v in _VALID.items()]
    code, message = _refusal(lambda: rs.create_tags(
        ResourceName=arn, Tags=batch + [{"Key": _BAD_KEY, "Value": "7"}]
    ))
    assert (code, message) == ("InvalidTagFault", _BAD_KEY_MESSAGE), (
        f"tagging with key {_BAD_KEY!r} answered {(code, message)!r}"
    )
    rs.create_tags(ResourceName=arn, Tags=[{"Key": "marker", "Value": "after-refusal"}])
    marked = {**base, "marker": "after-refusal"}
    after_refusal = _await_tags(rs, arn, marked)
    assert after_refusal == marked, (
        f"once a later tag write is visible the group lists {after_refusal!r}, expected {marked!r}; "
        "none of the refused batch should have landed"
    )

    rs.create_tags(ResourceName=arn, Tags=batch)
    want = {**marked, **_VALID}
    applied = _await_tags(rs, arn, want)
    assert applied == want, f"the batch without the bad key left tags {applied!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
