"""untag-resource-overlong-foreign-region-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-overlong-foreign-region-arn-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]

# The model caps an API ARN at 75 characters; past that, only a longer Region segment fits the form.
_ARN_MAX = 75
_ARN_PATTERN = re.compile(r"^arn:aws:appsync:[A-Za-z0-9_/.-]{0,63}:\d{12}:apis/[0-9A-Za-z_-]{26}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the untag was accepted, returning {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a 76-character ARN whose Region segment is not the endpoint's
    Region, naming the expected Region and removing nothing; the API's own ARN untags the key.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-untaglen-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK, "owner": "platform"},
    )["graphqlApi"]
    api_id, arn = api["apiId"], api["arn"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    assert _ARN_PATTERN.match(arn) and len(arn) <= _ARN_MAX, (
        f"the API ARN is {len(arn)} characters and does not fit the documented form"
    )

    assert arn.split(":")[3] == ctx.region, "the API ARN does not name the endpoint's Region"
    padded_region = ctx.region + "x" * (_ARN_MAX + 1 - len(arn))
    too_long = arn.replace(f":{ctx.region}:", f":{padded_region}:", 1)
    assert len(too_long) == _ARN_MAX + 1 and _ARN_PATTERN.match(too_long), (
        f"the probe ARN is {len(too_long)} characters; expected {_ARN_MAX + 1} in the ARN form"
    )

    code, message = _refusal(
        lambda: appsync.untag_resource(resourceArn=too_long, tagKeys=["owner"])
    )
    assert (code, message) == (
        "BadRequestException",
        f"Invalid input resource arn: expected region {ctx.region}",
    ), (
        f"a {len(too_long)}-character ARN was refused with {code!r}: {message!r}"
    )

    kept = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
    assert kept == {"sim2real": CHECK, "owner": "platform"}, (
        f"after the refused untag the API's tags are {kept!r}"
    )

    appsync.untag_resource(resourceArn=arn, tagKeys=["owner"])
    remaining: dict = {}
    for attempt in range(8):
        remaining = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
        if remaining == {"sim2real": CHECK}:
            break
        time.sleep(min(2**attempt, 8))
    assert remaining == {"sim2real": CHECK}, (
        f"untagging 'owner' through the API's own ARN left {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
