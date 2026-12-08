"""update-approval-team-unknown-own-team-not-found-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-approval-team-unknown-own-team-not-found-rejected"
GROUP = "state"
SERVICES = ["mpa"]

CALLER_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$")
POLICY_ARN = re.compile(r"^arn:aws[a-z-]*:mpa:::aws:policy/.+$")
NOT_FOUND = "The requested resource does not exist."


def _refusal(call):
    """The (code, message, status) a call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        body = err.response["Error"]
        return body["Code"], body.get("Message"), err.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _team_arns(mpa):
    """Every approval-team ARN the account lists, across all pages."""
    arns, token = set(), None
    while True:
        page = mpa.list_approval_teams(**({"NextToken": token} if token else {}))
        arns.update(t["Arn"] for t in page.get("ApprovalTeams", []))
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating an approval team the caller's own account never created answers 404 not found for
    both a description edit and an MFA sync, and the update creates no team.
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert CALLER_ARN.match(caller), f"caller ARN has an unexpected shape: {caller!r}"
    partition, account = caller.split(":")[1], caller.split(":")[4]
    # Multi-party approval resources live only in us-east-1, whatever the run's Region.
    mpa = ctx.client("mpa", region="us-east-1")

    # positive control: the service answers this caller, and its catalog reads succeed
    policies = mpa.list_policies(MaxResults=5)["Policies"]
    assert policies, f"ListPolicies returned no AWS managed policies: {policies!r}"
    assert all(POLICY_ARN.match(p["Arn"]) for p in policies), (
        f"policy ARNs have an unexpected shape: {[p['Arn'] for p in policies]!r}"
    )
    team = f"arn:{partition}:mpa:us-east-1:{account}:approval-team/sim2real-upd-{uuid.uuid4().hex[:16]}"
    assert team not in _team_arns(mpa), "a never-created team ARN is already listed"

    by_description = _refusal(lambda: mpa.update_approval_team(Arn=team, Description="revised"))
    assert by_description == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"a description update of an unknown team answered {by_description!r}"
    )
    by_action = _refusal(
        lambda: mpa.update_approval_team(Arn=team, UpdateActions=["SYNCHRONIZE_MFA_DEVICES"])
    )
    assert by_action == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"an MFA-sync update of an unknown team answered {by_action!r}"
    )

    # the refused updates left no team behind: the read and the listing still do not see it
    lookup = _refusal(lambda: mpa.get_approval_team(Arn=team))
    assert lookup == ("ResourceNotFoundException", NOT_FOUND, 404), (
        f"GetApprovalTeam after the refused updates answered {lookup!r}"
    )
    assert team not in _team_arns(mpa), "ListApprovalTeams lists the team a refused update named"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
