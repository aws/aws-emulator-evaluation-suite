"""untag-resource-tag-keys-count-bounds-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-keys-count-bounds-rejected"
GROUP = "negative-classes"
SERVICES = ["scheduler"]


def _discard_group(sch, name):
    try:
        sch.delete_schedule_group(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refusal_of(call):
    """``(code, message)`` the call is refused with; an untag that succeeds fails the check here."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the untag should have been refused but returned {result!r}")


def _tag_map(sch, arn):
    return {t["Key"]: t["Value"] for t in sch.list_tags_for_resource(ResourceArn=arn)["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource takes at most 200 tag keys: 201 keys are refused and remove nothing, 200 keys
    (absent keys among them) remove exactly the present ones named, and an empty key list is refused.
    """
    sch = ctx.client("scheduler")
    group = ctx.unique_name("sim2real-behav-utk-")
    arn = sch.create_schedule_group(
        Name=group,
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "retained", "Value": "stays"},
            {"Key": "removable", "Value": "goes"},
        ],
    )["ScheduleGroupArn"]
    ctx.on_cleanup(lambda: _discard_group(sch, group))
    before = _tag_map(sch, arn)
    assert before == {"sim2real": CHECK, "retained": "stays", "removable": "goes"}, (
        f"the new group carries tags {before!r}"
    )

    fillers = [f"never-set-{i:03d}" for i in range(200)]

    too_many = ["removable"] + fillers
    assert len(too_many) == 201, f"built {len(too_many)} keys, expected 201"
    got = _refusal_of(lambda: sch.untag_resource(ResourceArn=arn, TagKeys=too_many))
    want = (
        "ValidationException",
        "1 validation error detected: Value '" + "[" + ", ".join(too_many) + "]"
        + "' at 'tagKeys' failed to satisfy constraint: Member must have length less than or equal to 200",
    )
    assert got == want, f"201 tag keys answered {got[0]!r} {got[1][-120:]!r}, expected {want[0]!r} {want[1][-120:]!r}"
    unchanged = _tag_map(sch, arn)
    assert unchanged == before, f"the refused untag changed the tags to {unchanged!r}"

    empty = _refusal_of(lambda: sch.untag_resource(ResourceArn=arn, TagKeys=[]))
    assert empty == (
        "ValidationException",
        "1 validation error detected: Value null at 'tagKeys' failed to satisfy constraint: Member must not be null",
    ), f"an empty tag key list answered {empty!r}"

    at_limit = ["removable"] + fillers[:199]
    assert len(at_limit) == 200, f"built {len(at_limit)} keys, expected 200"
    sch.untag_resource(ResourceArn=arn, TagKeys=at_limit)
    after = _tag_map(sch, arn)
    assert after == {"sim2real": CHECK, "retained": "stays"}, (
        f"after untagging 200 keys the group carries {after!r}, expected only sim2real and retained"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
