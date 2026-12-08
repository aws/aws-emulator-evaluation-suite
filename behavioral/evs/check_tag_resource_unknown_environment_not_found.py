"""tag-resource-unknown-environment-not-found."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-unknown-environment-not-found"
GROUP = "errors"
SERVICES = ["evs"]


def _denial(op):
    """Invoke op and hand back (code, message, response) of its error; a success raises."""
    try:
        reply = op()
    except ClientError as failure:
        err = failure.response["Error"]
        return err["Code"], err.get("Message", ""), failure.response
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Tagging an environment ARN in the caller's own account and Region that names no
    environment is refused with ResourceNotFoundException and the fixed message "Resource cannot
    be found."; ListTagsForResource on the same ARN is refused with the same code and message.

    Reference: https://docs.aws.amazon.com/evs/latest/APIReference/API_TagResource.html
    """
    evs = ctx.client("evs")
    caller = ctx.client("sts").get_caller_identity()["Account"]
    assert len(caller) == 12 and caller.isdigit(), "caller account is not a 12-digit id"
    token = hashlib.sha256(ctx.unique_name("sim2real-evs-tag-").encode()).hexdigest()[:10]
    env_id = f"env-{token}"
    arn = f"arn:aws:evs:{ctx.region}:{caller}:environment/{env_id}"

    known = set()
    for page in evs.get_paginator("list_environments").paginate():
        known.update(s["environmentArn"] for s in page["environmentSummaries"])
    assert arn not in known, "the generated environment ARN already names an environment"

    code, message, _ = _denial(
        lambda: evs.tag_resource(resourceArn=arn, tags={"team": "storage", "tier": "gold"})
    )
    assert code == "ResourceNotFoundException", f"TagResource refused with {code!r}"
    assert message == "Resource cannot be found.", f"unexpected TagResource message {message!r}"

    read_code, read_message, _ = _denial(lambda: evs.list_tags_for_resource(resourceArn=arn))
    assert read_code == "ResourceNotFoundException", (
        f"ListTagsForResource on the same ARN answered {read_code!r}"
    )
    assert read_message == "Resource cannot be found.", (
        f"ListTagsForResource message was {read_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
