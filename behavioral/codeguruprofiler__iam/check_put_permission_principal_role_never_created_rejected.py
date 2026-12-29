"""put-permission-principal-role-never-created-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-permission-principal-role-never-created-rejected"
GROUP = "resource-policy"
SERVICES = ["codeguruprofiler", "iam"]

_INVALID = "One or more invalid Principal ARNs in the request"
_REVISION = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the grant to be refused, but it was accepted: {answer!r}")


def _granted(cgp, name: str, principals: list[str], **extra):
    """PutPermission of ``principals``, retried only while IAM has yet to publish a new role."""
    pause = 1.0
    for attempt in range(10):
        try:
            return cgp.put_permission(profilingGroupName=name, actionGroup="agentPermissions",
                                      principals=principals, **extra)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _revision(answer: dict) -> str:
    """The revisionId of a PutPermission answer, checked against the documented pattern."""
    revision = answer.get("revisionId")
    assert isinstance(revision, str) and _REVISION.fullmatch(revision), (
        f"PutPermission returned revisionId {revision!r}, not a lowercase UUID"
    )
    return revision


def _principals(policy: str) -> set[str]:
    """Every AWS principal a resource policy document names."""
    named = set()
    for statement in json.loads(policy)["Statement"]:
        who = statement["Principal"]["AWS"]
        named.update([who] if isinstance(who, str) else who)
    return named


def _policy(cgp, name: str):
    """The group's parsed resource policy, or None when GetPolicy carries none."""
    body = cgp.get_policy(profilingGroupName=name)
    return json.loads(body["policy"]) if "policy" in body else None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutPermission resolves each principal in IAM: a role ARN that was never created, alone or
    beside a real role, is refused ValidationException and no policy is written; the real role alone,
    and two real roles together, are accepted.
    """
    cgp = ctx.client("codeguruprofiler")
    iam = ctx.client("iam")

    name = ctx.unique_name("sim2real-xsvc-cgp-pr-")
    cgp.create_profiling_group(profilingGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=name: cgp.delete_profiling_group(profilingGroupName=n),
                             "ResourceNotFoundException"))

    real_name = ctx.unique_name("sim2real-xsvc-cgp-real-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    real_arn = iam.create_role(RoleName=real_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=real_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    peer_name = ctx.unique_name("sim2real-xsvc-cgp-peer-")
    peer_arn = iam.create_role(RoleName=peer_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=peer_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    partition = real_arn.split(":")[1]
    ghost_arn = (f"arn:{partition}:iam::{ctx.account}:role/"
                 f"{ctx.unique_name('sim2real-xsvc-cgp-ghost-')}")

    code, msg = _rejection(lambda: cgp.put_permission(
        profilingGroupName=name, actionGroup="agentPermissions", principals=[ghost_arn]))
    assert code == "ValidationException", f"granting a never-created role gave {code!r}: {msg!r}"
    assert msg == _INVALID, f"refusal message was {msg!r}, expected {_INVALID!r}"
    state = _policy(cgp, name)
    assert state is None, f"after the refused grant the group holds the policy {state!r}"

    # Two real roles in one grant are accepted, so the ghost is what refuses the mixed list below.
    pair = _granted(cgp, name, [real_arn, peer_arn])
    pair_revision = _revision(pair)
    named = _principals(pair["policy"])
    assert named == {real_arn, peer_arn}, f"the two-role grant's policy names {named!r}"

    accepted = _granted(cgp, name, [real_arn], revisionId=pair_revision)
    revision = _revision(accepted)
    assert revision != pair_revision, "replacing the grant left the revisionId unchanged"

    code, msg = _rejection(lambda: cgp.put_permission(
        profilingGroupName=name, actionGroup="agentPermissions",
        principals=[real_arn, ghost_arn], revisionId=revision))
    assert code == "ValidationException", f"a mixed principal list gave {code!r}: {msg!r}"
    assert msg == _INVALID, f"mixed-list refusal message was {msg!r}, expected {_INVALID!r}"

    deadline = time.monotonic() + 60
    read = cgp.get_policy(profilingGroupName=name)
    while read.get("revisionId") != revision and time.monotonic() < deadline:
        time.sleep(2)
        read = cgp.get_policy(profilingGroupName=name)
    current = read.get("revisionId")
    assert current == revision, (
        f"the refused mixed grant left the revision at {current!r}, expected {revision!r}"
    )
    named = _principals(read["policy"])
    assert named == {real_arn}, (
        f"the policy names {named!r}; the refused mixed grant must leave only the real role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
