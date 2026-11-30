"""disabled-rule-keeps-its-ecs-target-and-delete-is-still-rejected-until-removed."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-rule-keeps-its-ecs-target-and-delete-is-still-rejected-until-removed"
GROUP = "ordering"
SERVICES = ["events"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disabling a scheduled rule keeps its ECS target attached, so DeleteRule on the DISABLED rule is still
    refused for having targets and the rule and target survive; only after RemoveTargets does the delete
    succeed. Switching a trigger off is not a way around the ordered teardown.
    """
    ev = ctx.client("events")
    tok = ctx.unique_name("sim2real-ebecs-")
    role = _role(ctx, f"{tok}-ev")
    _rule(ctx, tok, ScheduleExpression="cron(05 23 27 * ? *)")
    ecs = {"TaskDefinitionArn": f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{tok}:1",
           "TaskCount": 1, "LaunchType": "EC2"}
    put = ev.put_targets(Rule=tok, Targets=[{"Id": "Target0", "RoleArn": role, "EcsParameters": ecs,
                                             "Arn": f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{tok}"}])
    assert put["FailedEntryCount"] == 0, f"PutTargets rejected the ECS target: {put['FailedEntries']!r}"

    ev.disable_rule(Name=tok)
    assert ev.describe_rule(Name=tok)["State"] == "DISABLED", "DisableRule must leave the rule DISABLED"
    targets = ev.list_targets_by_rule(Rule=tok)["Targets"]
    assert [(t["Id"], t["EcsParameters"]["TaskDefinitionArn"]) for t in targets] == [
        ("Target0", ecs["TaskDefinitionArn"])], f"disabling the rule must keep its ECS target, got {targets!r}"

    got = _error(lambda: ev.delete_rule(Name=tok))
    expected = ("ValidationException", "Rule can't be deleted since it has targets.")
    assert got == expected, f"DeleteRule on the DISABLED rule with a target must be {expected!r}, got {got!r}"
    assert ev.describe_rule(Name=tok)["State"] == "DISABLED", "the refused delete must leave the rule DISABLED"
    ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=tok)["Targets"]]
    assert ids == ["Target0"], f"the refused delete must leave the target, got {ids!r}"

    removed = ev.remove_targets(Rule=tok, Ids=["Target0"])
    assert removed["FailedEntryCount"] == 0, f"RemoveTargets failed: {removed['FailedEntries']!r}"
    ev.delete_rule(Name=tok)
    got = _error(lambda: ev.describe_rule(Name=tok))
    expected = ("ResourceNotFoundException", f"Rule {tok} does not exist on EventBus default.")
    assert got == expected, f"after the ordered delete DescribeRule must be {expected!r}, got {got!r}"


def _role(ctx, name: str) -> str:
    """A role EventBridge may assume, for the target to name; its delete raises on failure."""
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop() -> None:
        deadline = time.monotonic() + 120
        while True:
            try:
                iam.delete_role(RoleName=name)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchEntity":
                    return
                if code == "DeleteConflict" and time.monotonic() < deadline:
                    time.sleep(5)
                    continue
                raise

    ctx.on_cleanup(drop)
    return arn


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _rule(ctx, name: str, **kwargs) -> str:
    """A rule on the default bus; its cleanup removes every target, then deletes it, and raises on failure."""
    ev = ctx.client("events")
    arn = ev.put_rule(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs)["RuleArn"]

    def drop() -> None:
        try:
            ids = [t["Id"] for t in ev.list_targets_by_rule(Rule=name)["Targets"]]
            if ids:
                ev.remove_targets(Rule=name, Ids=ids)
            ev.delete_rule(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
