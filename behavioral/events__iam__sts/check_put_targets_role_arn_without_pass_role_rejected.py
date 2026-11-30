"""put-targets-role-arn-without-pass-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-targets-role-arn-without-pass-role-rejected"
GROUP = "permissions"
SERVICES = ["events", "iam", "sts"]

_TARGET_ID = "relay"
_SESSION = "put-targets-caller"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, name: str, principal: dict, actions: list[str], resource: str) -> str:
    """A role trusting ``principal`` whose one inline policy allows ``actions`` on ``resource``."""
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant(ctx, iam, name, "base", actions, resource)
    return arn


def _grant(ctx, iam, role: str, policy: str, actions: list[str], resource: str,
           condition: dict | None = None) -> None:
    stmt = {"Effect": "Allow", "Action": actions, "Resource": resource}
    if condition:
        stmt["Condition"] = condition
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [stmt]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                             "NoSuchEntity"))


def _caller(ctx, role_arn: str):
    """An EventBridge client signing as ``role_arn``, once its trust policy has propagated."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    creds = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
             "aws_session_token": c["SessionToken"]}
    return ctx.client("events", creds=creds)


def _until_allowed(fn, code: str, message: str | None = None):
    """``fn()`` once a just-granted permission is effective; only that denial is waited through."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == code and message in (None, err["Message"])
            if not waiting or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _targets(events, rule: str, bus: str) -> list[dict]:
    pages = events.get_paginator("list_targets_by_rule").paginate(Rule=rule, EventBusName=bus)
    return [t for page in pages for t in page["Targets"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutTargets naming a target RoleArn is refused when the caller may not iam:PassRole that
    role, and stores no target; granting PassRole makes the identical call succeed.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-events-iam-roles.html
    """
    events, iam = ctx.client("events"), ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-passrole-")
    tags_ = [{"Key": "sim2real", "Value": CHECK}]

    source_bus = f"{name}-src"
    events.create_event_bus(Name=source_bus, Tags=tags_)
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=source_bus),
                             "ResourceNotFoundException"))
    sink_bus = f"{name}-dst"
    sink_arn = events.create_event_bus(Name=sink_bus, Tags=tags_)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=sink_bus),
                             "ResourceNotFoundException"))
    rule_arn = events.put_rule(Name=name, EventBusName=source_bus, State="ENABLED", Tags=tags_,
                               EventPattern=json.dumps({"source": ["sim2real.relay"]}))["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, EventBusName=source_bus),
                             "ResourceNotFoundException"))

    relay_role = _role(ctx, iam, f"{name}-relay", {"Service": "events.amazonaws.com"},
                       ["events:PutEvents"], sink_arn)
    caller_name = f"{name}-caller"
    caller_arn = _role(ctx, iam, caller_name, {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       ["events:PutTargets", "events:ListTargetsByRule"], rule_arn)
    caller = _caller(ctx, caller_arn)
    session = f"arn:aws:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"
    denied = ("AccessDeniedException", (
        f"User: {session} is not authorized to perform: iam:PassRole on resource: {relay_role} "
        "because no identity-based policy allows the iam:PassRole action"))

    listed = _until_allowed(lambda: caller.list_targets_by_rule(Rule=name,
                                                                EventBusName=source_bus),
                            "AccessDeniedException")
    assert listed["Targets"] == [], f"the new rule already lists targets {listed['Targets']!r}"

    # Registered after the roles, so the target is gone before either role is deleted.
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=name, EventBusName=source_bus, Ids=[_TARGET_ID]),
        "ResourceNotFoundException"))
    target = {"Id": _TARGET_ID, "Arn": sink_arn, "RoleArn": relay_role}
    got = _refusal(lambda: caller.put_targets(Rule=name, EventBusName=source_bus,
                                              Targets=[target]))
    assert got == denied, f"PutTargets without iam:PassRole was answered {got!r}"
    assert _targets(events, name, source_bus) == [], (
        f"the refused PutTargets stored {_targets(events, name, source_bus)!r}")

    _grant(ctx, iam, caller_name, "pass", ["iam:PassRole"], relay_role,
           {"StringEquals": {"iam:PassedToService": "events.amazonaws.com"}})
    put = _until_allowed(lambda: caller.put_targets(Rule=name, EventBusName=source_bus,
                                                    Targets=[target]), *denied)
    assert put["FailedEntryCount"] == 0, f"PutTargets with PassRole failed: {put['FailedEntries']!r}"
    stored = [(t["Id"], t["Arn"], t.get("RoleArn")) for t in _targets(events, name, source_bus)]
    assert stored == [(_TARGET_ID, sink_arn, relay_role)], (
        f"after PassRole was granted the rule lists {len(stored)} target(s): {stored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
