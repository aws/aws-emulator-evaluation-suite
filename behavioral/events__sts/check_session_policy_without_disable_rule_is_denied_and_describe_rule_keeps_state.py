"""session-policy-without-disable-rule-is-denied-and-describe-rule-keeps-state."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-without-disable-rule-is-denied-and-describe-rule-keeps-state"
GROUP = "session-policy"
SERVICES = ["events", "sts"]

_NARROW = "sim2real-narrow"
_FULL = "sim2real-full"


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
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _assume(ctx, role_arn: str, session: str, policy: dict | None):
    """STS credentials for ``role_arn``, retried while the new role's trust policy propagates."""
    sts = ctx.client("sts")
    kw = {"Policy": json.dumps(policy)} if policy else {}
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=session, **kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _clients(ctx, creds: dict):
    keys = {"aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"]}
    return ctx.client("events", creds=keys), ctx.client("sts", creds=keys)


def _state(events, rule: str, bus: str) -> str:
    """The rule's State, retried while a just-minted session is not yet recognized or allowed."""
    for attempt in range(10):
        try:
            return events.describe_rule(Name=rule, EventBusName=bus)["State"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("UnrecognizedClientException", "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _settled(events, rule: str, bus: str, want: str) -> str:
    """DescribeRule's State polled until it reads ``want`` or the bounded wait ends."""
    deadline = time.monotonic() + 30
    while True:
        state = _state(events, rule, bus)
        if state == want or time.monotonic() > deadline:
            return state
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AssumeRole session policy that omits events:DisableRule denies it even though the role
    allows it; DescribeRule keeps reporting ENABLED until a session the policy permits disables it.
    """
    events = ctx.client("events")
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bus = ctx.unique_name("sim2real-xsvc-sess-")
    events.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    rule = ctx.unique_name("sim2real-xsvc-sess-")
    rule_arn = events.put_rule(Name=rule, EventBusName=bus, State="ENABLED", Tags=tag,
                               EventPattern=json.dumps({"source": ["sim2real.session"]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))

    partition = rule_arn.split(":")[1]
    role = ctx.unique_name("sim2real-xsvc-sess-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="rule-switch", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["events:DescribeRule", "events:EnableRule", "events:DisableRule"],
            "Resource": rule_arn}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="rule-switch"),
                             "NoSuchEntity"))

    narrow_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["events:DescribeRule", "events:EnableRule"],
        "Resource": rule_arn}]}
    narrow = _assume(ctx, role_arn, _NARROW, narrow_policy)
    full = _assume(ctx, role_arn, _FULL, None)
    narrow_events, narrow_sts = _clients(ctx, narrow["Credentials"])
    full_events, full_sts = _clients(ctx, full["Credentials"])

    narrow_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_NARROW}"
    who = narrow_sts.get_caller_identity()["Arn"]
    assert (narrow["AssumedRoleUser"]["Arn"], who) == (narrow_arn, narrow_arn), (
        "the narrow session's AssumedRoleUser and caller identity do not both name the role session"
    )

    assert _state(narrow_events, rule, bus) == "ENABLED", "the new rule did not read ENABLED"
    code, message = _refusal(lambda: narrow_events.disable_rule(Name=rule, EventBusName=bus))
    assert code == "AccessDeniedException", (
        f"DisableRule outside the session policy was answered with code {code!r}"
    )
    assert (message.startswith("User: ")
            and " is not authorized to perform: events:DisableRule on resource: " in message
            and message.endswith(" because no session policy allows the events:DisableRule action")), (
        "the DisableRule refusal does not say no session policy allows events:DisableRule"
    )
    kept = _state(narrow_events, rule, bus)
    assert kept == "ENABLED", f"after the denied DisableRule the rule reads {kept!r}"

    full_events.disable_rule(Name=rule, EventBusName=bus)
    off = _settled(full_events, rule, bus, "DISABLED")
    assert off == "DISABLED", f"after the permitted DisableRule the rule reads {off!r}"
    assert full_sts.get_caller_identity()["Arn"].endswith(f"assumed-role/{role}/{_FULL}"), (
        "the permitted DisableRule was not made as the session without a session policy"
    )

    narrow_events.enable_rule(Name=rule, EventBusName=bus)
    on = _settled(events, rule, bus, "ENABLED")
    assert on == "ENABLED", f"after the narrow session's EnableRule the rule reads {on!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
