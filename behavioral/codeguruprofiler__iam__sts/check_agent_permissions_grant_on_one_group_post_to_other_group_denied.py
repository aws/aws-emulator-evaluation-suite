"""agent-permissions-grant-on-one-group-post-to-other-group-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-permissions-grant-on-one-group-post-to-other-group-denied"
GROUP = "resource-policy"
SERVICES = ["codeguruprofiler", "iam", "sts"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _while_propagating(fn, code: str, tries: int = 10):
    """Retry ``fn`` on ``code`` alone, backing off, while a policy change takes effect."""
    wait = 1.0
    for i in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or i == tries - 1:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError("unreachable")


def _sample() -> bytes:
    now = int(time.time() * 1000)
    graph = {"frameId": "ALL", "runnableCount": 4, "children": {}}
    return json.dumps({"start": now - 30_000, "end": now, "callgraph": graph}).encode()


def _reported_at(cgp, name: str):
    status = cgp.describe_profiling_group(profilingGroupName=name)["profilingGroup"]
    return status.get("profilingStatus", {}).get("latestAgentProfileReportedAt")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A grant on one profiling group does not reach another: the role's PostAgentProfile to an
    ungranted group is refused AccessDeniedException and records nothing, until that group grants it.
    """
    cgp = ctx.client("codeguruprofiler")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    granted = ctx.unique_name("sim2real-xsvc-cgp-a-")
    other = ctx.unique_name("sim2real-xsvc-cgp-b-")
    for pg in (granted, other):
        cgp.create_profiling_group(profilingGroupName=pg, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=pg: cgp.delete_profiling_group(profilingGroupName=n),
                                 "ResourceNotFoundException"))
    other_arn = cgp.describe_profiling_group(profilingGroupName=other)["profilingGroup"]["arn"]

    role_name = ctx.unique_name("sim2real-xsvc-cgp-poster-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(doc),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    # The role is an invalid principal until IAM has published it.
    _while_propagating(lambda: cgp.put_permission(profilingGroupName=granted,
                                                  actionGroup="agentPermissions",
                                                  principals=[role_arn]), "ValidationException")

    assumed = _while_propagating(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="poster"), "AccessDenied")
    k = assumed["Credentials"]
    poster = ctx.client("codeguruprofiler", creds={
        "aws_access_key_id": k["AccessKeyId"], "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"]})
    session_arn = assumed["AssumedRoleUser"]["Arn"]

    # Positive control: the group that grants the role accepts its profile.
    _while_propagating(lambda: poster.post_agent_profile(
        profilingGroupName=granted, agentProfile=_sample(), contentType="application/json"),
        "AccessDeniedException")

    code, msg = _denied(lambda: poster.post_agent_profile(
        profilingGroupName=other, agentProfile=_sample(), contentType="application/json"))
    assert code == "AccessDeniedException", f"posting to the ungranted group gave {code!r}: {msg!r}"
    expected = (f"User: {session_arn} is not authorized to perform: "
                f"codeguru-profiler:PostAgentProfile on resource: {other_arn} because no "
                f"identity-based policy allows the codeguru-profiler:PostAgentProfile action")
    assert msg == expected, f"denial message was {msg!r}, expected {expected!r}"

    deadline = time.monotonic() + 60
    granted_at = None
    while time.monotonic() < deadline and granted_at is None:
        granted_at = _reported_at(cgp, granted)
        if granted_at is None:
            time.sleep(2)
    assert granted_at is not None, "the granted group never recorded the role's profile"
    other_at = _reported_at(cgp, other)
    assert other_at is None, f"the ungranted group recorded a profile at {other_at!r}"

    # Granting the second group too lets the identical post through.
    cgp.put_permission(profilingGroupName=other, actionGroup="agentPermissions",
                       principals=[role_arn])
    _while_propagating(lambda: poster.post_agent_profile(
        profilingGroupName=other, agentProfile=_sample(), contentType="application/json"),
        "AccessDeniedException")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and other_at is None:
        other_at = _reported_at(cgp, other)
        if other_at is None:
            time.sleep(2)
    assert other_at is not None, "once granted, the second group still recorded no profile"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
