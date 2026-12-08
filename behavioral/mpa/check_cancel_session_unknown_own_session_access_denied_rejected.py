"""cancel-session-unknown-own-session-access-denied-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-session-unknown-own-session-access-denied-rejected"
GROUP = "permission"
SERVICES = ["mpa"]

CALLER_ARN = re.compile(r"^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$")
POLICY_ARN = re.compile(r"^arn:aws[a-z-]*:mpa:::aws:policy/.+$")
DENIED = ("AccessDeniedException", "Access Denied.", 403)


def _answer_of_refusal(request):
    """What request() is refused with, as (code, message, status); being accepted fails the check."""
    try:
        ok = request()
    except ClientError as err:
        r = err.response
        return r["Error"]["Code"], r["Error"].get("Message"), r["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"a refusal was expected but the request returned {ok!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling an unknown session in the caller's own account answers 403 Access Denied on every
    attempt, the answer GetSession gives the same ARN, while ListSessions of its team answers 404.
    """
    me = ctx.client("sts").get_caller_identity()["Arn"]
    assert CALLER_ARN.match(me), f"caller ARN has an unexpected shape: {me!r}"
    pieces = me.split(":")
    # Multi-party approval runs in us-east-1 only.
    mpa = ctx.client("mpa", region="us-east-1")

    policy = mpa.list_policies(MaxResults=1)["Policies"]
    assert policy and POLICY_ARN.match(policy[0]["Arn"]), f"ListPolicies answered {policy!r}"

    owner = f"sim2real-cs-{uuid.uuid4().hex[:16]}"
    team = f"arn:{pieces[1]}:mpa:us-east-1:{pieces[4]}:approval-team/{owner}"
    session = f"arn:{pieces[1]}:mpa:us-east-1:{pieces[4]}:session/{owner}/{uuid.uuid4().hex[:24]}"

    read = _answer_of_refusal(lambda: mpa.get_session(SessionArn=session))
    assert read == DENIED, f"GetSession of an unknown own-account session answered {read!r}"

    first = _answer_of_refusal(lambda: mpa.cancel_session(SessionArn=session))
    assert first == DENIED, f"CancelSession of an unknown own-account session answered {first!r}"
    again = _answer_of_refusal(lambda: mpa.cancel_session(SessionArn=session))
    assert again == DENIED, f"a repeated CancelSession answered {again!r}, unlike the first"

    # the session's team is answered as not found, not as denied
    listing = _answer_of_refusal(lambda: mpa.list_sessions(ApprovalTeamArn=team))
    assert listing == ("ResourceNotFoundException", "The requested resource does not exist.", 404), (
        f"ListSessions of the session's team answered {listing!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
