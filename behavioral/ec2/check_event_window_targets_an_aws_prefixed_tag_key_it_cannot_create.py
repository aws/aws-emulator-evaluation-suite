"""event-window-targets-an-aws-prefixed-tag-key-it-cannot-create."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-window-targets-an-aws-prefixed-tag-key-it-cannot-create"
GROUP = "event-windows"
SERVICES = ["ec2"]

_MANAGED_KEY = "aws:cloudformation:stack-name"
_WINDOW_GONE = "InvalidInstanceEventWindowIDNotFound"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _guarded(undo, *gone: str):
    """Cleanup wrapper: ``gone`` codes mean already deleted, every other failure raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _described(ec2, window_id: str) -> dict:
    return ec2.describe_instance_event_windows(
        InstanceEventWindowIds=[window_id])["InstanceEventWindows"][0]


def _settle(ctx, read, done, what: str, budget_s: float = 120.0):
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s; last read {seen!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """An event window accepts an AWS-managed aws:-prefixed tag key as its association target and
    lists it back, although the same key is refused when the caller tries to create it as a tag.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-evw-awskey-")
    window = ec2.create_instance_event_window(
        Name=name,
        TimeRanges=[{"StartWeekDay": "saturday", "StartHour": 1,
                     "EndWeekDay": "saturday", "EndHour": 6}],
        TagSpecifications=[{"ResourceType": "instance-event-window",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["InstanceEventWindow"]
    window_id = window["InstanceEventWindowId"]
    assert re.fullmatch(r"iew-[0-9a-f]{17}", str(window_id)), (
        f"an event window id is iew- followed by 17 hex digits; got {window_id!r}")
    ctx.on_cleanup(_guarded(
        lambda w=window_id: ec2.delete_instance_event_window(
            InstanceEventWindowId=w, ForceDelete=True),
        _WINDOW_GONE))

    stack_name = ctx.unique_name("sim2real-stack-")
    target = {"Key": _MANAGED_KEY, "Value": stack_name}
    answer = ec2.associate_instance_event_window(
        InstanceEventWindowId=window_id,
        AssociationTarget={"InstanceTags": [target]},
    )["InstanceEventWindow"]["AssociationTarget"]
    assert answer.get("Tags") == [target], (
        f"the association answer must carry exactly the aws:-prefixed target; got {answer!r}")
    assert answer.get("InstanceIds") == [] and answer.get("DedicatedHostIds") == [], (
        f"a tag association must leave the other target kinds empty; got {answer!r}")

    listed = _settle(ctx, lambda: _described(ec2, window_id),
                     lambda w: w["State"] == "active",
                     f"event window {name} reaching 'active'")
    assert listed["AssociationTarget"].get("Tags") == [target], (
        f"DescribeInstanceEventWindows must list the aws:-prefixed target; got "
        f"{listed['AssociationTarget']!r}")

    # The same key as a tag the caller writes is refused: aws: keys are reserved.
    got = _refusal(lambda: ec2.create_tags(
        Resources=[window_id], Tags=[{"Key": _MANAGED_KEY, "Value": stack_name}]))
    assert got == ("InvalidParameterValue",
                   f"Value ( {_MANAGED_KEY} ) for parameter key is invalid. "
                   "Tag keys starting with 'aws:' are reserved for internal use"), (
        f"tagging the window with an aws:-prefixed key returned {got!r}")
    # Legal neighbour: a key without the reserved prefix is accepted on the same window.
    plain = {"Key": "stack-name", "Value": stack_name}
    ec2.create_tags(Resources=[window_id], Tags=[plain])
    own_tags = _settle(ctx, lambda: _described(ec2, window_id).get("Tags", []),
                       lambda tags_seen: plain in tags_seen,
                       f"the unreserved tag appearing on event window {name}")
    assert all(t["Key"] != _MANAGED_KEY for t in own_tags), (
        f"the refused tag must not be on the window; its tags are {own_tags!r}")

    ec2.disassociate_instance_event_window(
        InstanceEventWindowId=window_id,
        AssociationTarget={"InstanceTags": [target]},
    )
    after = _settle(ctx, lambda: _described(ec2, window_id),
                    lambda w: w["State"] == "active" and not w["AssociationTarget"].get("Tags"),
                    f"the aws:-prefixed target leaving event window {name}")
    assert after["AssociationTarget"].get("Tags", []) == [], (
        f"after disassociation the window must hold no tag target; got {after['AssociationTarget']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
