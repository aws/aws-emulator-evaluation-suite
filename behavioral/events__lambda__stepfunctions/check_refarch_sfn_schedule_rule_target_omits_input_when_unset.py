"""refarch-sfn-schedule-rule-target-omits-input-when-unset."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-sfn-schedule-rule-target-omits-input-when-unset"
GROUP = "job-poller-topology"
SERVICES = ["events", "stepfunctions"]

# A flat jump: the first firing can land anywhere from a few seconds to just over a minute after
# PutRule, and a second is a rate period after that.
_FIRE_DEADLINE_S = 360.0


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-rule-schedule.html
@tags("axis:happy-path", "cap:c4", "concern:eventing", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A rate-schedule rule whose state machine target declares no Input is invoked on its own
    cadence, and each StartExecution receives EventBridge's own scheduled-event envelope -- not a
    reshaped or empty payload -- with a fresh envelope id on every firing.
    """
    ev = ctx.client("events")
    sfn = ctx.client("stepfunctions")

    sfn_role = _create_role(ctx, "states.amazonaws.com", [])
    definition = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    sm_name = ctx.unique_name("sim2real-poller-")
    sm_arn = sfn.create_state_machine(
        name=sm_name, definition=json.dumps(definition), roleArn=sfn_role, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}],
    )["stateMachineArn"]
    ctx.on_cleanup(lambda: sfn.delete_state_machine(stateMachineArn=sm_arn))

    ev_role = _create_role(
        ctx, "events.amazonaws.com",
        [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": sm_arn}],
    )

    rule_name = ctx.unique_name("sim2real-pollerrule-")
    rule_arn = ev.put_rule(
        Name=rule_name, ScheduleExpression="rate(1 minute)", State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(lambda: _delete_rule(ctx, rule_name))
    ev.put_targets(Rule=rule_name, Targets=[{"Id": "Target0", "Arn": sm_arn, "RoleArn": ev_role}])

    targets = _list_all_targets(ev, rule_name)
    assert len(targets) == 1 and targets[0].get("Arn") == sm_arn, (
        f"the target must be wired to {sm_arn!r} before any firing can be meaningful; "
        f"ListTargetsByRule returned {targets!r}"
    )

    before = {e["name"] for e in _list_all_executions(sfn, sm_arn)}
    deadline = time.monotonic() + _FIRE_DEADLINE_S
    new_names: set[str] = set()
    while time.monotonic() < deadline:
        new_names = {e["name"] for e in _list_all_executions(sfn, sm_arn)} - before
        if len(new_names) >= 2:
            break
        time.sleep(5)
    assert len(new_names) >= 2, (
        f"the rate(1 minute) rule {rule_name!r} should have started at least 2 executions of "
        f"{sm_arn!r} within {_FIRE_DEADLINE_S}s; only {sorted(new_names)!r} appeared"
    )

    envelopes = []
    for execution in _list_all_executions(sfn, sm_arn):
        if execution["name"] not in new_names:
            continue
        desc = sfn.describe_execution(executionArn=execution["executionArn"])
        envelope = json.loads(desc["input"])
        for member in ("version", "id", "detail-type", "source", "account", "time", "region",
                       "resources", "detail"):
            assert member in envelope, (
                f"execution {desc['executionArn']!r} input must be EventBridge's own scheduled-"
                f"event envelope, which carries {member!r}; got {desc['input'][:400]!r}"
            )
        assert envelope["detail-type"] == "Scheduled Event", (
            f"a target with no Input must receive EventBridge's own envelope unmodified; "
            f"detail-type was {envelope['detail-type']!r}"
        )
        assert envelope["detail"] == {}, (
            f"a scheduled firing with no Input carries an empty detail; got {envelope['detail']!r}"
        )
        assert envelope["source"] == "aws.events", (
            f"the envelope's source should be 'aws.events'; got {envelope['source']!r}"
        )
        assert envelope["resources"] == [rule_arn], (
            f"the envelope must attribute the firing to the rule that caused it ({rule_arn!r}); "
            f"got {envelope['resources']!r}"
        )
        assert envelope["account"] == ctx.account, (
            f"the envelope's account should be {ctx.account!r}; got {envelope['account']!r}"
        )
        assert envelope["region"] == ctx.region, (
            f"the envelope's region should be {ctx.region!r}; got {envelope['region']!r}"
        )
        envelopes.append(envelope)

    ids = [e["id"] for e in envelopes]
    assert len(set(ids)) == len(ids), (
        f"each firing's StartExecution input must carry EventBridge's OWN fresh envelope id -- a "
        f"target that reshaped or cached the input would repeat one: got {ids!r}"
    )


def _list_all_targets(ev, rule_name):
    """Every target, paginated: the account is shared and page one is not the answer."""
    targets = []
    token = None
    while True:
        kwargs = {"Rule": rule_name, "Limit": 100}
        if token:
            kwargs["NextToken"] = token
        resp = ev.list_targets_by_rule(**kwargs)
        targets.extend(resp.get("Targets") or [])
        token = resp.get("NextToken")
        if not token:
            return targets


def _list_all_executions(sfn, sm_arn):
    """Every execution of the state machine, paginated."""
    executions = []
    token = None
    while True:
        kwargs = {"stateMachineArn": sm_arn}
        if token:
            kwargs["nextToken"] = token
        resp = sfn.list_executions(**kwargs)
        executions.extend(resp.get("executions") or [])
        token = resp.get("nextToken")
        if not token:
            return executions


def _delete_rule(ctx, rule_name):
    """A rule with targets cannot be deleted, so detach first."""
    ev = ctx.client("events")
    try:
        ids = [t["Id"] for t in _list_all_targets(ev, rule_name)]
        if ids:
            ev.remove_targets(Rule=rule_name, Ids=ids)
        ev.delete_rule(Name=rule_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"could not delete events rule {rule_name}: {exc}") from exc


def _create_role(ctx, principal, statements):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    if statements:
        policy_name = f"{role_name}-policy"
        iam.put_role_policy(
            RoleName=role_name, PolicyName=policy_name,
            PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        )
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return iam.get_role(RoleName=role_name)["Role"]["Arn"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
