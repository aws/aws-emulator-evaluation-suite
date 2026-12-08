"""delete-inactive-approval-team-version-session-arn-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-inactive-approval-team-version-session-arn-rejected"
GROUP = "validation"
SERVICES = ["mpa"]

CALLER_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$")
TEAM_PATTERN = "arn:aws(-[^:]+)?:mpa:[a-z0-9-]{1,20}:[0-9]{12}:approval-team/[a-zA-Z0-9._-]+"
NOT_FOUND = "The requested resource does not exist."
# The rejected value is masked: it is the run's own session ARN.
PATTERN_ERROR = re.compile(
    r"1 validation error detected: Value '[^']+' at 'arn' failed to satisfy constraint: "
    r"Member must satisfy regular expression pattern: " + re.escape(TEAM_PATTERN)
)


def _rejection(op):
    """The ClientError's (code, message, status) for op(); op succeeding is itself a failure."""
    try:
        value = op()
    except ClientError as e:
        return (
            e.response["Error"]["Code"],
            e.response["Error"].get("Message"),
            e.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"op was accepted instead of refused: {value!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an inactive version of an unknown team in the caller's own account answers 200, while
    the same delete naming a session ARN is refused 400 with the approval-team ARN pattern error.
    """
    identity = ctx.client("sts").get_caller_identity()["Arn"]
    assert CALLER_ARN.match(identity), f"caller ARN has an unexpected shape: {identity!r}"
    part, acct = identity.split(":")[1], identity.split(":")[4]
    # Approval teams exist only in us-east-1.
    mpa = ctx.client("mpa", region="us-east-1")

    team_id = f"sim2real-dv-{uuid.uuid4().hex[:16]}"
    team = f"arn:{part}:mpa:us-east-1:{acct}:approval-team/{team_id}"
    session = f"arn:{part}:mpa:us-east-1:{acct}:session/{team_id}/{uuid.uuid4().hex[:16]}"

    # legal neighbour: the approval-team form passes validation and the delete answers 200
    accepted = mpa.delete_inactive_approval_team_version(Arn=team, VersionId="1")
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the well-formed delete answered {accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    wrong_form = _rejection(
        lambda: mpa.delete_inactive_approval_team_version(Arn=session, VersionId="1")
    )
    code, message, status = wrong_form
    assert (code, status) == ("ValidationException", 400), (
        f"a session-ARN delete answered {wrong_form!r}"
    )
    assert PATTERN_ERROR.fullmatch(message or ""), f"a session-ARN delete answered {message!r}"

    # the team named by the accepted delete is still unknown
    lookup = _rejection(lambda: mpa.get_approval_team(Arn=team))
    assert lookup == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"GetApprovalTeam of the unknown team answered {lookup!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
