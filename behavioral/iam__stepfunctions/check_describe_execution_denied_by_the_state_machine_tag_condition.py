"""describe-execution-denied-by-the-state-machine-tag-condition."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-execution-denied-by-the-state-machine-tag-condition"
GROUP = "tag-based-authorization"
SERVICES = ["iam", "stepfunctions"]

_TAG_KEY = "clearance"
# IAM appends a per-request pointer to the authorization details; only the text before it is fixed.
_DETAILS_SUFFIX = re.compile(
    r"\. Go to \S+ for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: [0-9a-z]+$"
)
# A Standard machine with closed executions stays DELETING for minutes.
_GONE_DEADLINE_S = 600.0


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], _DETAILS_SUFFIX.sub("", message)
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _new_role(ctx, iam, prefix: str, trust: dict, policy: dict) -> str:
    """A role with one inline policy, returned by its ARN; both removals are registered as they are made."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[\w-]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"state machine still describes {_GONE_DEADLINE_S:.0f} s after its delete: {arn}")


def _machine(ctx, sfn, role_arn: str, clearance: str) -> str:
    """A Standard Pass-only state machine tagged with ``clearance``; retried while its role propagates."""
    definition = {"StartAt": "Echo", "States": {"Echo": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-xsvc-tagauth-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}, {"key": _TAG_KEY, "value": clearance}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn), (
        f"CreateStateMachine returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:stateMachine:<name>: {arn!r}"
    )
    return arn


def _closed_execution(ctx, sfn, machine_arn: str) -> str:
    """Run the machine once and return the execution ARN after it leaves RUNNING."""
    run_name = ctx.unique_name("run-")
    arn = sfn.start_execution(stateMachineArn=machine_arn, name=run_name,
                              input=json.dumps({"ticket": 41}))["executionArn"]
    machine_name = machine_arn.rsplit(":", 1)[1]
    assert re.fullmatch(
        rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:execution:"
        rf"{re.escape(machine_name)}:{re.escape(run_name)}", arn), (
        f"StartExecution returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:execution:<machine>:<run>: {arn!r}"
    )
    deadline = time.monotonic() + 45.0
    while True:
        status = sfn.describe_execution(executionArn=arn)["status"]
        if status != "RUNNING":
            assert status == "SUCCEEDED", f"the Pass-only execution ended {status!r}"
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} 45 s after it started")
        time.sleep(1)


def _as_role(ctx, role_arn: str, session: str):
    """(assumed-role ARN, a Step Functions client signing as the role)."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    keys = got["Credentials"]
    client = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return got["AssumedRoleUser"]["Arn"], client


def _describe_once_allowed(sfn_as_role, execution_arn: str, label: str) -> dict:
    """DescribeExecution as the role, waiting out the propagation of a grant or a tag change."""
    for attempt in range(10):
        try:
            return sfn_as_role.describe_execution(executionArn=execution_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempt == 9:
                raise AssertionError(f"{label}: still refused after 10 attempts: {_refusal_text(exc)!r}") from exc
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _refusal_text(exc: ClientError) -> str:
    """The refusal's message without its per-request suffix."""
    return _DETAILS_SUFFIX.sub("", exc.response["Error"].get("Message", ""))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DescribeExecution grant on aws:ResourceTag is judged by the tags of the execution's state
    machine: a non-matching machine's execution is refused, and once that machine is retagged to
    match, its next execution is readable by the same role.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/sfn-best-practices.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    sfn_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    sfn_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}]}
    machine_role_arn = _new_role(ctx, iam, "sim2real-xsvc-tagauth-sfn-", sfn_trust, sfn_policy)

    cleared = _machine(ctx, sfn, machine_role_arn, "granted")
    withheld = _machine(ctx, sfn, machine_role_arn, "withheld")
    cleared_run = _closed_execution(ctx, sfn, cleared)
    withheld_run = _closed_execution(ctx, sfn, withheld)

    reader_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    reader_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "states:DescribeExecution", "Resource": "*",
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TAG_KEY}": "granted"}}}]}
    reader_arn = _new_role(ctx, iam, "sim2real-xsvc-tagauth-reader-", reader_trust, reader_policy)
    caller_arn, sfn_as_role = _as_role(ctx, reader_arn, "tag-reader")

    # Positive control: the grant reads the execution of the machine whose tag matches.
    seen = _describe_once_allowed(sfn_as_role, cleared_run, "the matching machine's execution")
    assert seen["executionArn"] == cleared_run and seen["status"] == "SUCCEEDED", (
        f"the matching machine's execution read back as {seen.get('executionArn')!r} {seen.get('status')!r}"
    )
    assert json.loads(seen["input"]) == {"ticket": 41}, f"its input read back as {seen.get('input')!r}"

    refused = _refusal(lambda: sfn_as_role.describe_execution(executionArn=withheld_run))
    expected = (
        "AccessDeniedException",
        f"User: {caller_arn} is not authorized to perform: states:DescribeExecution on resource: "
        f"{withheld_run} because no identity-based policy allows the states:DescribeExecution action",
    )
    assert refused == expected, f"reading the withheld machine's execution gave {refused!r}, expected {expected!r}"

    # The refusal changed nothing: the owner still reads the execution and the tag is as set.
    owner_view = sfn.describe_execution(executionArn=withheld_run)
    assert owner_view["status"] == "SUCCEEDED", f"the withheld execution now reads {owner_view['status']!r}"
    held = {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=withheld)["tags"]}
    assert held.get(_TAG_KEY) == "withheld", f"the withheld machine's tags are {held!r}"

    # Retagging the machine is the one change: its next execution is readable by the same role.
    sfn.tag_resource(resourceArn=withheld, tags=[{"key": _TAG_KEY, "value": "granted"}])
    retagged = {t["key"]: t["value"] for t in sfn.list_tags_for_resource(resourceArn=withheld)["tags"]}
    assert retagged.get(_TAG_KEY) == "granted", f"the retagged machine's tags are {retagged!r}"
    later_run = _closed_execution(ctx, sfn, withheld)
    lifted = _describe_once_allowed(sfn_as_role, later_run, "the retagged machine's new execution")
    assert lifted["executionArn"] == later_run and lifted["stateMachineArn"] == withheld, (
        f"the new execution read back as {lifted.get('executionArn')!r} of {lifted.get('stateMachineArn')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
