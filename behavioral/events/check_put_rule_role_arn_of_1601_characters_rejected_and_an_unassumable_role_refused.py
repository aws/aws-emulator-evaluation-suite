"""put-rule-role-arn-of-1601-characters-rejected-and-an-unassumable-role-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-role-arn-of-1601-characters-rejected-and-an-unassumable-role-refused"
GROUP = "validation"
SERVICES = ["events"]

_PATTERN = json.dumps({"source": ["sim2real.rolearn.check"]})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _assumable_message(role_arn: str) -> str:
    return f"Provided role '{role_arn}' cannot be assumed by principal 'events.amazonaws.com'."


def _put_rule_once_role_trusts(ev, rule: str, bus: str, role_arn: str) -> dict:
    """PutRule naming a freshly created role, retried while the role's trust has not propagated."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ev.put_rule(Name=rule, EventBusName=bus, EventPattern=_PATTERN,
                               RoleArn=role_arn, Tags=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "ValidationException"
                           and err["Message"] == _assumable_message(role_arn))
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)  # IAM exposes no signal for when a new trust policy takes effect
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutRule stores a role the events principal can assume, refuses a 1600-character RoleArn
    naming no assumable role, and refuses a 1601-character one on length, leaving the rule as it was.
    """
    ev = ctx.client("events")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-rule-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    bus = ctx.unique_name("sim2real-rolearn-bus-")
    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule = ctx.unique_name("sim2real-rolearn-rule-")
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    _put_rule_once_role_trusts(ev, rule, bus, role_arn)
    stored = ev.describe_rule(Name=rule, EventBusName=bus)
    assert stored.get("RoleArn") == role_arn, (
        f"DescribeRule returned RoleArn {stored.get('RoleArn')!r}, not the role the rule was put with"
    )

    arn_prefix = f"arn:aws:iam::{ctx.account}:role/"
    at_limit = arn_prefix + "p" * (1600 - len(arn_prefix))
    other_rule = ctx.unique_name("sim2real-rolearn-none-")
    ctx.on_cleanup(_teardown(lambda: ev.delete_rule(Name=other_rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    got = _refusal(lambda: ev.put_rule(Name=other_rule, EventBusName=bus, EventPattern=_PATTERN,
                                       RoleArn=at_limit))
    assert got == ("ValidationException", _assumable_message(at_limit)), (
        f"a 1600-character RoleArn naming no role was answered with {got!r}"
    )
    absent = _refusal(lambda: ev.describe_rule(Name=other_rule, EventBusName=bus))
    assert absent == ("ResourceNotFoundException",
                      f"Rule {other_rule} does not exist on EventBus {bus}."), (
        f"the refused PutRule left a readable rule: {absent!r}"
    )

    past_limit = at_limit + "p"
    got = _refusal(lambda: ev.put_rule(Name=rule, EventBusName=bus, EventPattern=_PATTERN,
                                       RoleArn=past_limit))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{past_limit}' at 'roleArn' failed to satisfy "
        "constraint: Member must have length less than or equal to 1600",
    ), f"a 1601-character RoleArn was answered with {got!r}"
    after = ev.describe_rule(Name=rule, EventBusName=bus)
    assert after.get("RoleArn") == role_arn, (
        f"the refused update changed the rule's RoleArn to one of {len(after.get('RoleArn') or '')} "
        "characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
