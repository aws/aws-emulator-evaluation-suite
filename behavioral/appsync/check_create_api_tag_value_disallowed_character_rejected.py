"""create-api-tag-value-disallowed-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-api-tag-value-disallowed-character-rejected"
GROUP = "tagging"
SERVICES = ["appsync"]

_IAM = [{"authType": "AWS_IAM"}]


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


def _create_event_api(ctx, appsync, name: str, tag_set: dict) -> dict:
    """Create an IAM-authorized Event API and register its delete."""
    api = appsync.create_api(
        name=name,
        eventConfig={
            "authProviders": _IAM,
            "connectionAuthModes": _IAM,
            "defaultPublishAuthModes": _IAM,
            "defaultSubscribeAuthModes": _IAM,
        },
        tags=tag_set,
    )["api"]
    ctx.on_cleanup(
        _teardown(lambda aid=api["apiId"]: appsync.delete_api(apiId=aid), "NotFoundException")
    )
    return api


def _refusal(ctx, appsync, name: str, tag_set: dict) -> tuple[str, str]:
    """``(code, message)`` of a refused create; an accepted one is cleaned up and fails."""
    try:
        api = _create_event_api(ctx, appsync, name, tag_set)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateApi accepted tags {tag_set!r} and made API {api['name']!r}")


def _api_names(appsync) -> set[str]:
    names: set[str] = set()
    for page in appsync.get_paginator("list_apis").paginate():
        names.update(a["name"] for a in page["apis"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApi refuses a tag value holding '#', outside the tag value character set, and makes
    no API, while the same tag with '-' in its place is stored and read back as sent.
    """
    appsync = ctx.client("appsync")
    refused_name = ctx.unique_name("sim2real-tagchr-")
    code, message = _refusal(
        ctx, appsync, refused_name, {"sim2real": CHECK, "build": "nightly#7"}
    )
    assert (code, message) == (
        "BadRequestException",
        "Tags can only contain letters, numbers, spaces, and the following special characters:"
        " _ . : / = + - @",
    ), f"a '#' in a tag value was refused with {code!r}: {message!r}"
    assert refused_name not in _api_names(appsync), "the refused CreateApi left an API behind"

    accepted_name = ctx.unique_name("sim2real-tagchr-")
    api = _create_event_api(ctx, appsync, accepted_name, {"sim2real": CHECK, "build": "nightly-7"})
    stored = appsync.list_tags_for_resource(resourceArn=api["apiArn"])["tags"]
    assert stored == {"sim2real": CHECK, "build": "nightly-7"}, (
        f"the accepted API carries tags {stored!r}"
    )
    assert appsync.get_api(apiId=api["apiId"])["api"]["name"] == accepted_name, (
        "GetApi does not return the accepted API under its name"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
