"""qualifier-condition-scopes-alias-and-version-deletes-denied-outside-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "qualifier-condition-scopes-alias-and-version-deletes-denied-outside-it"
GROUP = "permission-boundary"
SERVICES = ["stepfunctions"]

_DETAILS_TAIL = (r"\. Go to \S+authorization-details/(?P<id>[a-z0-9]+) for complete details, or call "
                 r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=id)")


def _flow(word: str) -> str:
    return json.dumps({"StartAt": "Say", "States": {
        "Say": {"Type": "Pass", "Result": {"word": word}, "End": True}}})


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


def _backoff(fn, codes: tuple[str, ...], what: str):
    """Call ``fn`` until it stops answering one of ``codes`` (a fresh role or policy propagating)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 12))
    raise AssertionError(f"{what} never took effect")


def _role(ctx, iam, principal: dict) -> tuple[str, str]:
    role = ctx.unique_name("sim2real-sfnqdel-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return role, arn


def _versions(sfn, sm_arn) -> set[str]:
    out, token = set(), None
    while True:
        page = sfn.list_state_machine_versions(stateMachineArn=sm_arn, **({"nextToken": token} if token else {}))
        out |= {v["stateMachineVersionArn"] for v in page["stateMachineVersions"]}
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A states:StateMachineQualifier condition scopes DeleteStateMachineAlias and
    DeleteStateMachineVersion: the listed alias and version are deleted, the others are denied and remain.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/auth-version-alias.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    _, exec_arn = _role(ctx, iam, {"Service": "states.amazonaws.com"})
    name = ctx.unique_name("sim2real-sfnqdel-")[:80]
    sm_arn = _backoff(lambda: sfn.create_state_machine(
        name=name, definition=_flow("one"), roleArn=exec_arn, type="STANDARD",
        tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"],
        ("AccessDeniedException",), "the execution role")
    ctx.on_cleanup(_gone_ok(lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        sm_arn), f"state machine ARN has an unexpected form: {sm_arn!r}"

    published = []
    for word in ("one", "two", "three"):
        if word != "one":
            sfn.update_state_machine(stateMachineArn=sm_arn, definition=_flow(word))
        v = sfn.publish_state_machine_version(stateMachineArn=sm_arn)["stateMachineVersionArn"]
        ctx.on_cleanup(_gone_ok(lambda a=v: sfn.delete_state_machine_version(stateMachineVersionArn=a)))
        published.append(v)
    v1, v2, v3 = published
    assert published == [f"{sm_arn}:{n}" for n in (1, 2, 3)], f"published versions: {published!r}"

    aliases = {}
    for alias in ("keep", "drop"):
        a = sfn.create_state_machine_alias(
            name=alias, routingConfiguration=[{"stateMachineVersionArn": v1, "weight": 100}],
        )["stateMachineAliasArn"]
        ctx.on_cleanup(_gone_ok(lambda x=a: sfn.delete_state_machine_alias(stateMachineAliasArn=x),
                                "ResourceNotFound"))
        aliases[alias] = a

    caller, caller_arn = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["states:DeleteStateMachineAlias", "states:DeleteStateMachineVersion"],
        "Resource": sm_arn,
        "Condition": {"ForAllValues:StringEquals": {"states:StateMachineQualifier": ["drop", "3"]}},
    }]}
    iam.put_role_policy(RoleName=caller, PolicyName="qualified-deletes", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda r=caller: iam.delete_role_policy(
        RoleName=r, PolicyName="qualified-deletes"), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-sfnqdel-")[:64]
    assumed = _backoff(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=session),
                       ("AccessDenied",), "the caller role's trust policy")
    who = assumed["AssumedRoleUser"]["Arn"]
    assert who.endswith(f":assumed-role/{caller}/{session}"), f"assumed-role ARN has an unexpected form: {who!r}"
    keys = assumed["Credentials"]
    scoped = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    # Positive controls: the listed alias and version are deletable by the scoped caller.
    _backoff(lambda: scoped.delete_state_machine_alias(stateMachineAliasArn=aliases["drop"]),
             ("AccessDeniedException", "UnrecognizedClientException"), "the caller's inline policy")
    gone = _refusal(lambda: sfn.describe_state_machine_alias(stateMachineAliasArn=aliases["drop"]))
    assert gone == ("ResourceNotFound", f"Resource not found: '{aliases['drop']}'"), (
        f"the deleted alias still reads: {gone!r}")
    scoped.delete_state_machine_version(stateMachineVersionArn=v3)

    def assert_denied(got: tuple[str, str], action: str) -> None:
        code, msg = got
        assert code == "AccessDeniedException", f"{action} outside the condition answered {got!r}"
        head = (f"User: {who} is not authorized to perform: states:{action} on resource: {sm_arn} "
                f"because no identity-based policy allows the states:{action} action")
        # AWS may append a pointer to the request's authorization details, keyed by a per-request id.
        tail = msg[len(head):] if msg.startswith(head) else None
        assert tail == "" or (tail is not None and re.fullmatch(_DETAILS_TAIL, tail)), (
            f"{action} denial message was {msg!r}, expected it to begin {head!r}")

    assert_denied(_refusal(lambda: scoped.delete_state_machine_alias(stateMachineAliasArn=aliases["keep"])),
                  "DeleteStateMachineAlias")
    assert_denied(_refusal(lambda: scoped.delete_state_machine_version(stateMachineVersionArn=v2)),
                  "DeleteStateMachineVersion")

    kept = sfn.describe_state_machine_alias(stateMachineAliasArn=aliases["keep"])
    assert kept["stateMachineAliasArn"] == aliases["keep"], f"the denied alias no longer reads: {kept!r}"
    deadline = time.monotonic() + 30.0
    while True:
        remaining = _versions(sfn, sm_arn)
        if remaining == {v1, v2} or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert remaining == {v1, v2}, (
        f"versions left: {sorted(r.rsplit(':', 1)[1] for r in remaining)!r}, expected ['1', '2']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
