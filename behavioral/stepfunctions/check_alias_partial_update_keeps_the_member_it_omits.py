"""alias-partial-update-keeps-the-member-it-omits."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-partial-update-keeps-the-member-it-omits"
GROUP = "aliases"
SERVICES = ["stepfunctions"]

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_machine(sfn, arn: str) -> None:
    """Delete the machine and read until it is DELETING or gone, so its role outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 60
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the state machine still reads {status!r} 60s after its delete")
        time.sleep(2)


def _definition(marker: str) -> str:
    return json.dumps({
        "StartAt": "Mark",
        "States": {"Mark": {"Type": "Pass", "Result": {"build": marker}, "End": True}},
    })


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-aliaspart-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _create_machine(ctx, sfn, role_arn: str) -> tuple[str, str]:
    """(state machine ARN, version 1 ARN); a new role is refused until it reaches the service."""
    name = ctx.unique_name("sim2real-behav-aliaspart-")
    delay = 1.0
    for attempt in range(8):
        try:
            made = sfn.create_state_machine(
                name=name, definition=_definition("one"), roleArn=role_arn, publish=True,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    sm_arn = made["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda a=sm_arn: _delete_machine(sfn, a), "StateMachineDoesNotExist"))
    return sm_arn, made["stateMachineVersionArn"]


def _finished(ctx, sfn, execution_arn: str) -> dict:
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        described = sfn.describe_execution(executionArn=execution_arn)
        if described["status"] in _TERMINAL:
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {described['status']!r} after {cap:.0f}s")
        time.sleep(1)


def _alias_once(ctx, sfn, alias_arn: str, settled) -> dict:
    """The alias as described once ``settled`` holds; an update is eventually consistent."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        described = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
        if settled(described):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"the alias never showed the update in {cap:.0f}s: {described!r}")
        time.sleep(1)


def _aliases(sfn, sm_arn: str) -> list:
    listed, token = [], None
    while True:
        page = sfn.list_state_machine_aliases(
            stateMachineArn=sm_arn, **({"nextToken": token} if token else {})
        )
        listed.extend(a["stateMachineAliasArn"] for a in page["stateMachineAliases"])
        token = page.get("nextToken")
        if not token:
            return listed


def _listed_once(ctx, sfn, sm_arn: str, alias_arn: str) -> list:
    """The machine's alias ARNs once ``alias_arn`` is among them; a list read may lag a create."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        listed = _aliases(sfn, sm_arn)
        if alias_arn in listed:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"the alias never appeared in the machine's list: {listed!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateStateMachineAlias changes only the member it names: a description-only update keeps
    the routing (runs still land on the routed version), a routing-only update keeps the text.

    Reference: https://docs.aws.amazon.com/step-functions/latest/apireference/API_UpdateStateMachineAlias.html
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-state-machine-alias.html
    """
    sfn = ctx.client("stepfunctions")
    sm_arn, v1_arn = _create_machine(ctx, sfn, _execution_role(ctx))
    ctx.on_cleanup(_teardown(
        lambda a=v1_arn: sfn.delete_state_machine_version(stateMachineVersionArn=a),
        "ResourceNotFound"))

    revised = sfn.update_state_machine(
        stateMachineArn=sm_arn, definition=_definition("two"), publish=True,
    )
    v2_arn = revised["stateMachineVersionArn"]
    ctx.on_cleanup(_teardown(
        lambda a=v2_arn: sfn.delete_state_machine_version(stateMachineVersionArn=a),
        "ResourceNotFound"))
    assert v2_arn != v1_arn, "publishing a revised definition returned the first version's ARN"

    alias_name = ctx.unique_name("live-")
    first_text = "routes every run to the first build"
    alias_arn = sfn.create_state_machine_alias(
        name=alias_name, description=first_text,
        routingConfiguration=[{"stateMachineVersionArn": v1_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_teardown(
        lambda a=alias_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a),
        "ResourceNotFound"))
    created = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)

    # Description only: the routing the request omits stays as it was.
    second_text = "description rewritten, routing untouched"
    sfn.update_state_machine_alias(stateMachineAliasArn=alias_arn, description=second_text)
    after_text = _alias_once(ctx, sfn, alias_arn, lambda d: d.get("description") == second_text)
    assert after_text["routingConfiguration"] == [
        {"stateMachineVersionArn": v1_arn, "weight": 100}
    ], f"a description-only update changed the routing to {after_text['routingConfiguration']!r}"
    assert after_text["creationDate"] == created["creationDate"], (
        f"creationDate moved from {created['creationDate']!r} to {after_text['creationDate']!r}"
    )

    run_arn = sfn.start_execution(stateMachineArn=alias_arn, input="{}")["executionArn"]
    ctx.on_cleanup(_teardown(lambda a=run_arn: sfn.stop_execution(executionArn=a),
                             "ExecutionDoesNotExist"))
    done = _finished(ctx, sfn, run_arn)
    assert done["status"] == "SUCCEEDED", f"the run through the alias ended {done['status']!r}"
    assert done.get("stateMachineVersionArn") == v1_arn, (
        "the run through the alias did not record the still-routed first version: "
        f"{done.get('stateMachineVersionArn')!r}"
    )
    assert done.get("stateMachineAliasArn") == alias_arn, (
        f"the run recorded alias {done.get('stateMachineAliasArn')!r}, expected the alias it started on"
    )
    assert json.loads(done["output"]) == {"build": "one"}, (
        f"the run through the alias produced {done['output']!r}, expected the first build's output"
    )

    # Routing only: the description the request omits stays as it was.
    to_v2 = [{"stateMachineVersionArn": v2_arn, "weight": 100}]
    sfn.update_state_machine_alias(stateMachineAliasArn=alias_arn, routingConfiguration=to_v2)
    after_route = _alias_once(
        ctx, sfn, alias_arn, lambda d: d["routingConfiguration"][0]["stateMachineVersionArn"] == v2_arn
    )
    assert after_route["routingConfiguration"] == to_v2, (
        f"routing after the update is {after_route['routingConfiguration']!r}, expected {to_v2!r}"
    )
    assert after_route["description"] == second_text, (
        f"a routing-only update changed the description to {after_route.get('description')!r}"
    )

    # The same request again is an idempotent no-op.
    sfn.update_state_machine_alias(stateMachineAliasArn=alias_arn, routingConfiguration=to_v2)
    repeated = _alias_once(ctx, sfn, alias_arn, lambda d: d["routingConfiguration"] == to_v2)
    assert (repeated["routingConfiguration"], repeated["description"]) == (to_v2, second_text), (
        "repeating the identical update changed the alias to "
        f"{(repeated['routingConfiguration'], repeated.get('description'))!r}"
    )

    listed = _listed_once(ctx, sfn, sm_arn, alias_arn)
    assert listed == [alias_arn], f"the machine lists aliases {listed!r}, expected only its one alias"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
