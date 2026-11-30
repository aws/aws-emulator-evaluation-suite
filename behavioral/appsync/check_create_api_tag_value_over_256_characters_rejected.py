"""create-api-tag-value-over-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-api-tag-value-over-256-characters-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]
_LIMIT = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_api(ctx, appsync, name: str, value: str) -> dict:
    """Create an IAM-authorized Event API whose one tag holds ``value``; register its delete."""
    api = appsync.create_api(
        name=name,
        eventConfig={
            "authProviders": _IAM,
            "connectionAuthModes": _IAM,
            "defaultPublishAuthModes": _IAM,
            "defaultSubscribeAuthModes": _IAM,
        },
        tags={"sim2real": value},
    )["api"]
    ctx.on_cleanup(
        _teardown(lambda aid=api["apiId"]: appsync.delete_api(apiId=aid), "NotFoundException")
    )
    return api


def _listed_names(appsync) -> set[str]:
    return {a["name"] for page in appsync.get_paginator("list_apis").paginate() for a in page["apis"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag value of 257 characters makes CreateApi fail with no API made, and one of exactly
    256 characters, the limit, is stored whole.
    """
    appsync = ctx.client("appsync")

    too_long = ctx.unique_name("sim2real-taglen-")
    try:
        made = _new_api(ctx, appsync, too_long, "v" * (_LIMIT + 1))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a {_LIMIT + 1}-character tag value was accepted on {made['name']!r}")
    # The refusal echoes the whole map, so the request carries exactly one tag.
    assert got == (
        "BadRequestException",
        f"1 validation error detected: Value '{{sim2real={'v' * (_LIMIT + 1)}}}' at 'addedTags'"
        " failed to satisfy constraint: Map value must satisfy constraint: [Member must have"
        f" length less than or equal to {_LIMIT}, Member must have length greater than or equal"
        " to 0]",
    ), (
        f"a {_LIMIT + 1}-character tag value was refused with {got!r}"
    )
    assert too_long not in _listed_names(appsync), "the refused create still produced an API"

    at_limit = ctx.unique_name("sim2real-taglen-")
    api = _new_api(ctx, appsync, at_limit, "v" * _LIMIT)
    stored = appsync.list_tags_for_resource(resourceArn=api["apiArn"])["tags"]
    assert stored == {"sim2real": "v" * _LIMIT}, (
        f"the {_LIMIT}-character tag came back as keys {sorted(stored)!r} with value lengths "
        f"{[len(v) for v in stored.values()]!r}"
    )
    assert at_limit in _listed_names(appsync), "the API created at the limit is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
