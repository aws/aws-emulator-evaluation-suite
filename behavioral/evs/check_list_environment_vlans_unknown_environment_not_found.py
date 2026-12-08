"""list-environment-vlans-unknown-environment-not-found."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-environment-vlans-unknown-environment-not-found"
GROUP = "errors"
SERVICES = ["evs"]

# Both refusals carry the requested environment id inside the same fixed sentence.
_MISSING_ENV = re.compile(r"^Environment (env-[a-zA-Z0-9]{10}) was not found$")


def _refused(call):
    """Run call and return (code, message, response) of its refusal; success is a failure."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", ""), err.response
    raise AssertionError(f"expected a refusal, but the call succeeded with {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing VLANs of a well-formed environment id the account does not own is refused with
    ResourceNotFoundException naming that id on every page size, and GetEnvironment agrees.

    Reference: https://docs.aws.amazon.com/evs/latest/APIReference/API_ListEnvironmentVlans.html
    """
    evs = ctx.client("evs")
    digest = hashlib.sha256(ctx.unique_name("sim2real-evs-vlan-").encode()).hexdigest()
    env_id = f"env-{digest[:10]}"

    owned = set()
    for page in evs.get_paginator("list_environments").paginate():
        owned.update(item["environmentId"] for item in page["environmentSummaries"])
    assert env_id not in owned, f"{env_id!r} already names an environment of this account"

    for size in (None, 1, 100):
        kwargs = {"environmentId": env_id}
        if size is not None:
            kwargs["maxResults"] = size
        code, message, response = _refused(lambda kw=kwargs: evs.list_environment_vlans(**kw))
        assert code == "ResourceNotFoundException", (
            f"ListEnvironmentVlans with maxResults={size!r} answered {code!r}"
        )
        named = _MISSING_ENV.match(message)
        assert named and named.group(1) == env_id, (
            f"maxResults={size!r} gave a message not naming the id: {message!r}"
        )
        assert response.get("resourceId") == env_id, (
            f"maxResults={size!r} gave resourceId {response.get('resourceId')!r}"
        )

    get_code, get_message, _ = _refused(lambda: evs.get_environment(environmentId=env_id))
    assert get_code == "ResourceNotFoundException", f"GetEnvironment answered {get_code!r}"
    get_named = _MISSING_ENV.match(get_message)
    assert get_named and get_named.group(1) == env_id, (
        f"GetEnvironment message does not name the id: {get_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
