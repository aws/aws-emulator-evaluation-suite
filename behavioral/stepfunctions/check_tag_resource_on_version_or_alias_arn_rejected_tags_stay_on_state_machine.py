"""tag-resource-on-version-or-alias-arn-rejected-tags-stay-on-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-version-or-alias-arn-rejected-tags-stay-on-state-machine"
GROUP = "tagging"
SERVICES = ["stepfunctions"]

_FLOW = {"StartAt": "Hold", "States": {"Hold": {"Type": "Pass", "End": True}}}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone_ok(undo, *codes):
    """Teardown that treats only the given not-found codes as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _tag_map(sfn, arn) -> dict:
    return {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=arn)["tags"]}


def _settled_tags(sfn, arn, expected: dict, budget_s: float = 30.0) -> dict:
    """The machine's tags once they equal ``expected``; the last read when they never do."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(sfn, arn)
        if seen == expected or time.monotonic() > deadline:
            return seen
        time.sleep(1.0)


def _make_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-sfntagver-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, name, role_arn) -> str:
    """Create the machine, waiting out a fresh role Step Functions cannot assume yet."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=json.dumps(_FLOW), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("CreateStateMachine never accepted the new role")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags belong to the state machine as a whole: TagResource and UntagResource refuse a version
    or alias ARN with ResourceNotFound, the machine's tags are untouched, and a version lists none.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-state-machine-version.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)
    name = ctx.unique_name("sim2real-sfntagver-")[:80]
    sm_arn = _make_machine(ctx, sfn, name, role_arn)
    ctx.on_cleanup(_gone_ok(lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        sm_arn), f"state machine ARN has an unexpected form: {sm_arn!r}"

    version_arn = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    ctx.on_cleanup(_gone_ok(
        lambda a=version_arn: sfn.delete_state_machine_version(stateMachineVersionArn=a)))
    assert version_arn == f"{sm_arn}:1", f"first version ARN was {version_arn!r}, expected {sm_arn}:1"
    alias_arn = sfn.create_state_machine_alias(
        name="current", routingConfiguration=[{"stateMachineVersionArn": version_arn, "weight": 100}],
    )["stateMachineAliasArn"]
    ctx.on_cleanup(_gone_ok(
        lambda a=alias_arn: sfn.delete_state_machine_alias(stateMachineAliasArn=a), "ResourceNotFound"))
    assert alias_arn == f"{sm_arn}:current", f"alias ARN was {alias_arn!r}, expected {sm_arn}:current"

    # Positive control: the unqualified ARN accepts the tag.
    sfn.tag_resource(resourceArn=sm_arn, tags=[{"key": "team", "value": "red"}])
    expected = {"sim2real": CHECK, "team": "red"}
    tagged = _settled_tags(sfn, sm_arn, expected)
    assert tagged == expected, f"state machine tags after TagResource: {tagged!r}, expected {expected!r}"

    for qualified in (version_arn, alias_arn):
        got = _refusal(lambda q=qualified: sfn.tag_resource(
            resourceArn=q, tags=[{"key": "lane", "value": "qualified"}]))
        assert got == ("ResourceNotFound", f"Resource not found: '{qualified}'"), (
            f"TagResource on a qualified ARN answered {got!r}")
    after = _tag_map(sfn, sm_arn)
    assert after == expected, (
        f"refused qualified TagResource changed the state machine's tags to {after!r}, expected {expected!r}")
    for qualified in (version_arn, alias_arn):
        got = _refusal(lambda q=qualified: sfn.untag_resource(resourceArn=q, tagKeys=["team"]))
        assert got == ("ResourceNotFound", f"Resource not found: '{qualified}'"), (
            f"UntagResource on a qualified ARN answered {got!r}")
        after = _tag_map(sfn, sm_arn)
        assert after == expected, (
            f"refused UntagResource on {qualified.rsplit(':', 1)[1]!r} changed the state machine's "
            f"tags to {after!r}, expected {expected!r}")
    for qualified in (version_arn, alias_arn):
        listed = sfn.list_tags_for_resource(resourceArn=qualified)["tags"]
        assert listed == [], f"ListTagsForResource on {qualified.rsplit(':', 1)[1]!r} gave {listed!r}, expected []"

    # A tag change is not a revision: publishing again hands back the existing version.
    sfn.untag_resource(resourceArn=sm_arn, tagKeys=["team"])
    again = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    assert again == version_arn, (
        f"publishing after a tag change returned {again!r}, expected the existing {version_arn!r}")
    final = _settled_tags(sfn, sm_arn, {"sim2real": CHECK})
    assert final == {"sim2real": CHECK}, f"state machine tags after UntagResource: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
