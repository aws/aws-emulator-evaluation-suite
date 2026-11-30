"""publish-version-description-over-256-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-version-description-over-256-chars-rejected"
GROUP = "versioning-validation"
SERVICES = ["stepfunctions"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _flow(note: str) -> str:
    return json.dumps(
        {"Comment": note, "StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


def _retire_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it is deleting or gone, before its role goes."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    for attempt in range(10):
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"state machine never began deleting: {arn}")


def _versions(sfn, arn: str) -> list[str]:
    found, token = [], None
    while True:
        kwargs = {"stateMachineArn": arn}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_state_machine_versions(**kwargs)
        found += [v["stateMachineVersionArn"] for v in page["stateMachineVersions"]]
        token = page.get("nextToken")
        if not token:
            return found


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """PublishStateMachineVersion refuses a 257-character description without publishing,
    and publishes with an empty or a 256-character one, each stored as sent.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-sfn-pubdesc-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-pubdesc-")
    for attempt in range(8):
        try:
            machine_arn = sfn.create_state_machine(
                name=name,
                definition=_flow("first revision"),
                roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role's trust policy takes a moment to become assumable.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2**attempt)
    ctx.on_cleanup(lambda a=machine_arn: _retire_machine(sfn, a))

    over = "d" * 257
    got = _refusal(lambda: sfn.publish_state_machine_version(stateMachineArn=machine_arn,
                                                             description=over))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'description' failed to satisfy constraint: "
        "Member must have length less than or equal to 256",
    )
    assert got == expected, f"a 257-character description was refused with {got!r}, expected {expected!r}"

    blank_arn = sfn.publish_state_machine_version(
        stateMachineArn=machine_arn, description=""
    )["stateMachineVersionArn"]
    # Version numbers start at 1, so a refused publish that still minted a version shifts them.
    assert blank_arn == f"{machine_arn}:1", f"the first version is {blank_arn!r}, not {machine_arn}:1"
    blank = sfn.describe_state_machine(stateMachineArn=blank_arn)
    assert blank.get("description", "") == "", (
        f"an empty description was stored as {blank.get('description')!r}"
    )

    sfn.update_state_machine(stateMachineArn=machine_arn, definition=_flow("second revision"))
    full = "d" * 256
    full_arn = sfn.publish_state_machine_version(
        stateMachineArn=machine_arn, description=full
    )["stateMachineVersionArn"]
    assert full_arn == f"{machine_arn}:2", f"the second version is {full_arn!r}, not {machine_arn}:2"
    stored = sfn.describe_state_machine(stateMachineArn=full_arn).get("description")
    assert stored == full, f"a 256-character description was stored as {stored!r}"

    published = sorted([blank_arn, full_arn])
    for attempt in range(8):
        listed = sorted(_versions(sfn, machine_arn))
        if listed == published:
            break
        time.sleep(min(2**attempt, 8))
    assert listed == published, f"versions listed are {listed!r}, expected {published!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
