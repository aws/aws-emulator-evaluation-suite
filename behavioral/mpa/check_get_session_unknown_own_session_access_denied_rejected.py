"""get-session-unknown-own-session-access-denied-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-unknown-own-session-access-denied-rejected"
GROUP = "permission"
SERVICES = ["mpa"]

CALLER_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$")
POLICY_ARN = re.compile(r"^arn:aws[a-z-]*:mpa:::aws:policy/.+$")


def _denial(fn):
    """(code, message, status) from the refusal fn raises; a success raises AssertionError."""
    try:
        resp = fn()
    except ClientError as exc:
        e = exc.response
        return e["Error"]["Code"], e["Error"].get("Message"), e["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the request was not refused: {resp!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session read in the caller's own account answers 403 Access Denied for an unknown session,
    while the parent team's reads answer 404 and a team-form ARN fails validation.
    """
    principal = ctx.client("sts").get_caller_identity()["Arn"]
    assert CALLER_ARN.match(principal), f"caller ARN has an unexpected shape: {principal!r}"
    _, partition, _, _, account = principal.split(":", 5)[:5]
    # Sessions and teams are kept only in us-east-1.
    mpa = ctx.client("mpa", region="us-east-1")

    listed = mpa.list_policies(MaxResults=2)["Policies"]
    assert listed and POLICY_ARN.match(listed[0]["Arn"]), f"ListPolicies answered {listed!r}"

    team_name = f"sim2real-gs-{uuid.uuid4().hex[:16]}"
    team = f"arn:{partition}:mpa:us-east-1:{account}:approval-team/{team_name}"
    session = f"arn:{partition}:mpa:us-east-1:{account}:session/{team_name}/{uuid.uuid4().hex[:20]}"

    read = _denial(lambda: mpa.get_session(SessionArn=session))
    assert read == ("AccessDeniedException", "Access Denied.", 403), (
        f"GetSession of an unknown own-account session answered {read!r}"
    )

    # the parent team reads disclose absence instead of denying
    team_read = _denial(lambda: mpa.get_approval_team(Arn=team))
    assert team_read == ("ResourceNotFoundException", "The requested resource does not exist.", 404), (
        f"GetApprovalTeam of the session's team answered {team_read!r}"
    )
    team_sessions = _denial(lambda: mpa.list_sessions(ApprovalTeamArn=team))
    assert team_sessions == (
        "ResourceNotFoundException", "The requested resource does not exist.", 404
    ), f"ListSessions of the session's team answered {team_sessions!r}"

    # a team ARN in the session position is refused before any lookup
    wrong_kind = _denial(lambda: mpa.get_session(SessionArn=team))
    assert wrong_kind == ("ValidationException", "Invalid Resource Arn", 400), (
        f"GetSession given an approval-team ARN answered {wrong_kind!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
