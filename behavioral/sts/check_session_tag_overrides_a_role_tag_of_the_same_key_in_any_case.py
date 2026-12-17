"""session-tag-overrides-a-role-tag-of-the-same-key-in-any-case."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-tag-overrides-a-role-tag-of-the-same-key-in-any-case"
GROUP = "session-tags"
SERVICES = ["sts"]

_OWNER = {"Key": "sim2real", "Value": "session-tag-override"}
# What a new role, or the first call on freshly vended credentials, answers until it propagates.
_WARMING = ("AccessDenied", "InvalidClientTokenId")


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: ``undo()`` failing with anything but ``not_found`` raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, decision text) of the error ``fn`` raises; raises when ``fn`` is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message", "")
        # Strip the optional pointer to per-request authorization details after the decision.
        return exc.response["Error"]["Code"], text.partition(". Go to https://")[0]
    raise AssertionError(f"expected a denial, AssumeRole returned {sorted(out)!r}")


def _eventually(fn, what: str):
    """``fn()`` retried on AccessDenied while new roles propagate; 10 attempts with backoff."""
    wait = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _WARMING or attempt == 9:
                raise
        # IAM offers nothing to poll for a role becoming assumable; back off, then retry.
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError(f"{what}: never granted")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session tag replaces the assumed role's own tag of the same key, whatever its letter
    case, so aws:PrincipalTag reads the session value and the role tag no longer decides."""
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    root = f"arn:aws:iam::{ctx.account}:root"

    base = ctx.unique_name("sim2real-sto-")
    gates = {colour: ctx.unique_name(f"sim2real-st{colour[0]}-") for colour in ("red", "blue")}
    gate_arn = {c: f"arn:aws:iam::{ctx.account}:role/{n}" for c, n in gates.items()}

    for colour, name in gates.items():
        iam.create_role(
            RoleName=name,
            Tags=[_OWNER],
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"AWS": root},
                    "Action": "sts:AssumeRole",
                    "Condition": {"StringEquals": {"aws:PrincipalTag/Team": colour}},
                }],
            }),
        )
        ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    iam.create_role(
        RoleName=base,
        Tags=[_OWNER, {"Key": "Team", "Value": "red"}],
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": root},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=base,
        PolicyName="reach-gates",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": sorted(gate_arn.values()),
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="reach-gates"), "NoSuchEntity"
    ))

    base_arn = f"arn:aws:iam::{ctx.account}:role/{base}"
    # The session tag key in each casing: lower, upper, the role tag's own and mixed.
    overrides = {"lower": "team", "upper": "TEAM", "same-case": "Team", "mixed": "tEAM"}
    sessions = {"role-tag-only": []}
    sessions.update({
        f"override-{label}": [{"Key": key, "Value": "blue"}] for label, key in overrides.items()
    })
    # The gate each session's effective Team value admits, and the one it must not reach.
    effective = {s: ("blue" if tagged else "red") for s, tagged in sessions.items()}
    other = {"red": "blue", "blue": "red"}
    clients = {}
    for session, session_tags in sessions.items():
        extra = {"Tags": session_tags} if session_tags else {}
        got = _eventually(
            lambda s=session, e=extra: sts.assume_role(RoleArn=base_arn, RoleSessionName=s, **e),
            f"the base role never became assumable as {session!r}",
        )["Credentials"]
        clients[session] = ctx.client("sts", creds={
            "aws_access_key_id": got["AccessKeyId"],
            "aws_secret_access_key": got["SecretAccessKey"],
            "aws_session_token": got["SessionToken"],
        })

    # Each session reaches the gate its effective Team value names.
    for session, colour in effective.items():
        hop = _eventually(
            lambda s=session, c=colour: clients[s].assume_role(
                RoleArn=gate_arn[c], RoleSessionName="through-gate"
            ),
            f"session {session!r} was not admitted by the {colour} gate",
        )
        suffix = hop["AssumedRoleUser"]["Arn"].rsplit(":", 1)[-1]
        assert suffix == f"assumed-role/{gates[colour]}/through-gate", (
            f"the {colour} gate session from {session!r} has ARN suffix {suffix!r}"
        )

    # And neither reaches the other gate: the role tag and the session tag never both apply.
    for session, admitted in effective.items():
        colour = other[admitted]
        got = _refused(lambda s=session, c=colour: clients[s].assume_role(
            RoleArn=gate_arn[c], RoleSessionName="wrong-gate"
        ))
        expected = (
            "AccessDenied",
            f"User: arn:aws:sts::{ctx.account}:assumed-role/{base}/{session} is not authorized "
            f"to perform: sts:AssumeRole on resource: {gate_arn[colour]}",
        )
        assert got == expected, (
            f"session {session!r} at the {colour} gate gave {got!r}, expected {expected!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
