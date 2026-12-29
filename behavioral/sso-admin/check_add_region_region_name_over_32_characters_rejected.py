"""add-region-region-name-over-32-characters-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-region-region-name-over-32-characters-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]

# Both names follow the Region-name form ^([a-z]+-){2,3}\d$; only their lengths differ.
_AT_LIMIT = "a" * 27 + "-bb-1"
_OVER_LIMIT = "a" * 28 + "-bb-1"


def _refused(call):
    """The (code, message) AWS answers with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddRegion refuses a 33-character RegionName by its length bound, while a 32-character name of
    the same form passes that bound and is refused only because the named instance does not exist.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_AddRegion.html
    """
    assert len(_AT_LIMIT) == 32 and len(_OVER_LIMIT) == 33, (len(_AT_LIMIT), len(_OVER_LIMIT))
    sso = ctx.client("sso-admin")
    # An instance id nobody owns: the request can never start a replication.
    absent = f"arn:aws:sso:::instance/ssoins-{uuid.uuid4().hex[:16]}"

    over = _refused(lambda: sso.add_region(InstanceArn=absent, RegionName=_OVER_LIMIT))
    assert over == (
        "ValidationException",
        "Value of input 'regionName' failed to satisfy constraint: "
        "Member must have length less than or equal to 32",
    ), f"33-character RegionName: {over!r}"

    at_limit = _refused(lambda: sso.add_region(InstanceArn=absent, RegionName=_AT_LIMIT))
    assert at_limit[0] == "AccessDeniedException", (
        f"32-character RegionName on an instance that does not exist: {at_limit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
