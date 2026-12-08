"""list-sessions-unknown-team-in-own-account-not-found."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-unknown-team-in-own-account-not-found"
GROUP = "error-semantics"
SERVICES = ["mpa"]
ABSENT = "The requested resource does not exist."
MALFORMED = (
    "1 validation error detected: Value '{value}' at 'approvalTeamArn' failed to satisfy"
    " constraint: Member must satisfy regular expression pattern:"
    " arn:aws(-[^:]+)?:mpa:[a-z0-9-]{{1,20}}:[0-9]{{12}}:approval-team/[a-zA-Z0-9._-]+"
)

_CALLER_ARN = re.compile(r"^arn:(aws[a-z-]*):(iam|sts)::(\d{12}):.+$")
_TEAM_ARN = re.compile(r"^arn:aws[a-z-]*:mpa:us-east-1:\d{12}:approval-team/[a-zA-Z0-9._-]+$")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSessions on a well-formed own-account approval team ARN naming no team is refused with
    ResourceNotFoundException, unlike the same ARN with a name outside the team-name pattern.
    ListApprovalTeams is the only success control: a team needs accepting Identity Center approvers.
    """
    # Multi-party approval resources live only in US East (N. Virginia).
    mpa = ctx.client("mpa", region="us-east-1")
    caller = ctx.client("sts").get_caller_identity()
    match = _CALLER_ARN.match(caller["Arn"])
    assert match, f"caller ARN has an unexpected shape: {caller['Arn']!r}"
    partition, account = match.group(1), match.group(3)
    assert account == caller["Account"], (
        f"caller ARN account {account!r} differs from Account {caller['Account']!r}"
    )

    team_name = ctx.unique_name("sim2real-absent-team-")
    team_arn = f"arn:{partition}:mpa:us-east-1:{account}:approval-team/{team_name}"
    assert _TEAM_ARN.match(team_arn), f"built team ARN has an unexpected shape: {team_arn!r}"

    # positive control: the same principal can list the account's approval teams
    names = set()
    for page in mpa.get_paginator("list_approval_teams").paginate():
        names.update(team.get("Name") for team in page["ApprovalTeams"])
    assert team_name not in names, f"ListApprovalTeams lists {team_name!r}, which was never created"

    # contrast: one character outside the team-name pattern is a validation refusal, not not-found
    bad_arn = f"{team_arn}!"
    got = _refusal(lambda: mpa.list_sessions(ApprovalTeamArn=bad_arn))
    assert got == ("ValidationException", MALFORMED.format(value=bad_arn)), (
        f"ListSessions on an approval team ARN outside the documented pattern answered {got!r}"
    )

    got = _refusal(lambda: mpa.list_sessions(ApprovalTeamArn=team_arn))
    assert got == ("ResourceNotFoundException", ABSENT), (
        f"ListSessions on an approval team that does not exist answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
