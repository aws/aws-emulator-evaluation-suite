"""publish-version-snapshots-the-current-revision-and-republish-returns-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-version-snapshots-the-current-revision-and-republish-returns-it"
GROUP = "versioning"
SERVICES = ["stepfunctions"]


def _doc(step: int) -> str:
    return json.dumps({
        "Comment": f"step {step}",
        "StartAt": "Only",
        "States": {"Only": {"Type": "Pass", "Result": step, "End": True}},
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(ctx, sfn, arn: str) -> None:
    """Delete the machine and poll until it no longer describes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    left = ctx.time_left()
    end = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 30.0)))
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"{arn!r} still describes after DeleteStateMachine")
        time.sleep(2)


def _version_arns(sfn, sm_arn: str) -> set:
    found, kw = set(), {}
    while True:
        page = sfn.list_state_machine_versions(stateMachineArn=sm_arn, **kw)
        found |= {v["stateMachineVersionArn"] for v in page["stateMachineVersions"]}
        if not page.get("nextToken"):
            return found
        kw = {"nextToken": page["nextToken"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PublishStateMachineVersion snapshots the machine's current revision; publishing again with
    no change in between returns that same version instead of minting another.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role_name = ctx.unique_name("sim2real-sfnpub-")[:64]
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    sm_name = ctx.unique_name("sim2real-sfnpub-")[:80]
    attempt = 0
    while True:
        try:
            sm_arn = sfn.create_state_machine(
                name=sm_name, definition=_doc(1), roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # the service principal cannot assume a brand-new role until IAM propagates it
            attempt += 1
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda arn=sm_arn: _gone(ctx, sfn, arn), holds_earlier=True)

    first = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    again = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    assert first == f"{sm_arn}:1", f"first publish returned {first!r}"
    assert again == first, f"a republish with no change returned {again!r}, not the existing {first!r}"

    edit = sfn.update_state_machine(stateMachineArn=sm_arn, definition=_doc(2))
    current_rev = edit["revisionId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", current_rev), (
        f"the update returned revisionId {current_rev!r}"
    )
    second = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
    assert second == f"{sm_arn}:2", f"publish after an update returned {second!r}"
    repeat = sfn.publish_state_machine_version(
        stateMachineArn=sm_arn, revisionId=current_rev
    )["stateMachineVersionArn"]
    assert repeat == second, (
        f"republishing the current revision by its id returned {repeat!r}, not {second!r}"
    )

    snap = sfn.describe_state_machine(stateMachineArn=second)
    assert snap.get("revisionId") == current_rev, (
        f"version 2 describes revision {snap.get('revisionId')!r}, not the current {current_rev!r}"
    )
    assert json.loads(snap["definition"]) == json.loads(_doc(2)), (
        f"version 2 definition is {snap['definition']!r}, not the current revision's"
    )
    old = sfn.describe_state_machine(stateMachineArn=first)
    assert old.get("revisionId") != current_rev, (
        f"version 1 describes the later revision {current_rev!r}"
    )
    assert json.loads(old["definition"]) == json.loads(_doc(1)), (
        f"version 1 definition became {old['definition']!r} after a later publish"
    )

    wanted = {first, second}
    left = ctx.time_left()
    end = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    listed = _version_arns(sfn, sm_arn)
    while not wanted <= listed and time.monotonic() < end:
        time.sleep(2)
        listed = _version_arns(sfn, sm_arn)
    assert listed == wanted, f"versions listed {sorted(listed)!r}, expected exactly {sorted(wanted)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
