"""alias-create-members-read-back-and-route-executions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-create-members-read-back-and-route-executions"
GROUP = "aliases"
SERVICES = ["stepfunctions"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_DESCRIPTION = "blue-green split between two published revisions"
_WEIGHTS = (70, 30)


def _definition(colour: str) -> str:
    return json.dumps({
        "StartAt": "Mark",
        "States": {"Mark": {"Type": "Pass", "Result": {"colour": colour}, "End": True}},
    })


def _gone_ok(undo, *codes):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _refusal(fn) -> dict:
    """The code, message and HTTP status of the refusal ``fn`` raises; success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return {"Code": exc.response["Error"]["Code"],
                "Message": exc.response["Error"].get("Message"),
                "Status": exc.response["ResponseMetadata"]["HTTPStatusCode"]}
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _machine(ctx, sfn, iam) -> str:
    role = ctx.unique_name("sim2real-sfnalias-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-sfnalias-sm-")
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(name=name, definition=_definition("blue"),
                                           roleArn=role_arn, tags=_TAG)["stateMachineArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    # Deleting the machine also deletes its versions and aliases.
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                            "StateMachineDoesNotExist"))
    return arn


def _finished(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after 120 s: {desc['status']!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DescribeStateMachineAlias returns the name, description and two-version routing an alias
    was created with; executions started on it run a routed version; once deleted it is not found.
    """
    sfn = ctx.client("stepfunctions")
    sm_arn = _machine(ctx, sfn, ctx.client("iam"))

    blue = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    sfn.update_state_machine(stateMachineArn=sm_arn, definition=_definition("green"))
    green = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    colour_of = {blue: "blue", green: "green"}
    assert blue != green, "two publishes of different definitions returned the same version ARN"

    alias_name = "live"
    routing = [{"stateMachineVersionArn": blue, "weight": _WEIGHTS[0]},
               {"stateMachineVersionArn": green, "weight": _WEIGHTS[1]}]
    created = sfn.create_state_machine_alias(name=alias_name, description=_DESCRIPTION,
                                             routingConfiguration=routing)
    alias_arn = created["stateMachineAliasArn"]
    ctx.on_cleanup(_gone_ok(lambda: sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn),
                            "ResourceNotFound"))
    assert alias_arn == f"{sm_arn}:{alias_name}", (
        f"the alias ARN is not the machine ARN qualified by the alias name: {alias_arn!r}"
    )

    desc = sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
    assert desc["name"] == alias_name, f"name read back as {desc['name']!r}, set {alias_name!r}"
    assert desc["description"] == _DESCRIPTION, (
        f"description read back as {desc.get('description')!r}, set {_DESCRIPTION!r}"
    )
    got_routing = sorted((r["stateMachineVersionArn"], r["weight"])
                         for r in desc["routingConfiguration"])
    want_routing = sorted((r["stateMachineVersionArn"], r["weight"]) for r in routing)
    assert got_routing == want_routing, (
        f"routing read back as weights {[w for _, w in got_routing]} over "
        f"{len(got_routing)} versions, set {[w for _, w in want_routing]}"
    )
    assert desc["stateMachineAliasArn"] == alias_arn, "describe names a different alias ARN"
    assert desc["creationDate"] == created["creationDate"], (
        f"describe creationDate {desc['creationDate']!r} differs from the create's "
        f"{created['creationDate']!r}"
    )

    for _ in range(3):
        started = sfn.start_execution(stateMachineArn=alias_arn)
        done = _finished(sfn, started["executionArn"])
        assert done["status"] == "SUCCEEDED", f"execution via the alias ended {done['status']!r}"
        assert done.get("stateMachineAliasArn") == alias_arn, (
            "the execution does not name the alias it was started on"
        )
        version = done.get("stateMachineVersionArn")
        assert version in colour_of, "the execution ran a version outside the alias's routing"
        output = json.loads(done["output"])
        assert output == {"colour": colour_of[version]}, (
            f"the execution's output {output!r} is not the routed version's Pass result "
            f"{ {'colour': colour_of[version]}!r}"
        )

    sfn.delete_state_machine_alias(stateMachineAliasArn=alias_arn)
    deadline = time.monotonic() + 60
    while True:
        # The delete may take a moment to reach every reader; poll until the alias is gone.
        try:
            sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn)
        except ClientError:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the deleted alias was still describable 60 s after the delete")
        time.sleep(2)
    gone = _refusal(lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=alias_arn))
    expected = {"Code": "ResourceNotFound", "Message": f"Resource not found: '{alias_arn}'",
                "Status": 400}
    assert gone == expected, (
        f"DescribeStateMachineAlias after the delete answered {gone['Code']!r} "
        f"{gone['Status']!r} with message {gone['Message']!r}, expected ResourceNotFound 400"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
