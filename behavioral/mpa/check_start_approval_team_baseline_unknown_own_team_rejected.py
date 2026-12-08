"""start-approval-team-baseline-unknown-own-team-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-approval-team-baseline-unknown-own-team-rejected"
GROUP = "state"
SERVICES = ["mpa"]

CALLER_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$")
POLICY_ARN = re.compile(r"^arn:aws[a-z-]*:mpa:::aws:policy/.+$")
REQUIRED_MISSING = "A resource required to fulfill this request does not exist."
NOT_FOUND = "The requested resource does not exist."


def _refused(fn):
    """Return (code, message, http status) of the ClientError fn raises; raise if fn succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, got a success: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Starting a baseline session for an unknown team in the caller's own account answers 404, with
    or without approver ids at the 20-id limit, and no baseline session is opened for the team.
    """
    who = ctx.client("sts").get_caller_identity()["Arn"]
    assert CALLER_ARN.match(who), f"caller ARN has an unexpected shape: {who!r}"
    fields = who.split(":")
    # Multi-party approval is served from us-east-1 only.
    mpa = ctx.client("mpa", region="us-east-1")

    catalog = mpa.list_policies(MaxResults=3)["Policies"]
    assert catalog and POLICY_ARN.match(catalog[0]["Arn"]), (
        f"ListPolicies did not return an AWS managed policy: {catalog!r}"
    )

    team = (
        f"arn:{fields[1]}:mpa:us-east-1:{fields[4]}:approval-team/"
        f"sim2real-base-{uuid.uuid4().hex[:16]}"
    )
    approvers = [str(uuid.uuid4()) for _ in range(20)]

    bare = _refused(lambda: mpa.start_approval_team_baseline(Arn=team))
    assert bare == ("ResourceNotFoundException", REQUIRED_MISSING, 404), (
        f"a baseline for an unknown team answered {bare!r}"
    )
    at_limit = _refused(lambda: mpa.start_approval_team_baseline(Arn=team, ApproverIds=approvers))
    assert at_limit == ("ResourceNotFoundException", REQUIRED_MISSING, 404), (
        f"a baseline naming 20 approver ids for an unknown team answered {at_limit!r}"
    )

    # nothing was opened: the team has no sessions to list and still does not resolve
    sessions = _refused(lambda: mpa.list_sessions(ApprovalTeamArn=team))
    assert sessions == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"ListSessions for the team a refused baseline named answered {sessions!r}"
    )
    team_read = _refused(lambda: mpa.get_approval_team(Arn=team))
    assert team_read == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"GetApprovalTeam after the refused baselines answered {team_read!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
