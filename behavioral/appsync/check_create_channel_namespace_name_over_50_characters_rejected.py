"""create-channel-namespace-name-over-50-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-namespace-name-over-50-characters-rejected"
GROUP = "channel-namespaces"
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


def _add_namespace(ctx, appsync, api_id: str, ns: str) -> dict:
    created = appsync.create_channel_namespace(apiId=api_id, name=ns)["channelNamespace"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=ns), "NotFoundException"
        )
    )
    return created


def _namespaces(appsync, api_id: str) -> set[str]:
    found: set[str] = set()
    for page in appsync.get_paginator("list_channel_namespaces").paginate(apiId=api_id):
        found.update(n["name"] for n in page["channelNamespaces"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A channel namespace name of 51 characters is refused and never listed, while names of 50
    and of 1 character, the two ends of the allowed length, are both created and listed.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-nslen-"),
        eventConfig={
            "authProviders": _IAM,
            "connectionAuthModes": _IAM,
            "defaultPublishAuthModes": _IAM,
            "defaultSubscribeAuthModes": _IAM,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    longest = "n" * 49 + "z"
    too_long = longest + "z"
    try:
        stray = _add_namespace(ctx, appsync, api_id, too_long)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a 51-character namespace name was accepted: {stray['name']!r}")
    # The name pattern itself caps the length at 50, so both constraints are reported.
    assert refusal == (
        "ValidationException",
        "2 validation errors detected: Value at 'name' failed to satisfy constraint: Member must"
        " have length less than or equal to 50; Value at 'name' failed to satisfy constraint:"
        " Member must satisfy regular expression pattern:"
        " ([A-Za-z0-9](?:[A-Za-z0-9\\-]{0,48}[A-Za-z0-9])?)",
    ), f"a 51-character namespace name was refused with {refusal!r}"
    assert too_long not in _namespaces(appsync, api_id), "the refused namespace is listed"

    made = {_add_namespace(ctx, appsync, api_id, ns)["name"] for ns in (longest, "q")}
    assert made == {longest, "q"}, f"the creates returned names {sorted(made)!r}"
    listed = _namespaces(appsync, api_id)
    assert listed == {longest, "q"}, (
        f"ListChannelNamespaces on the API returned {sorted(listed)!r}"
    )
    got = appsync.get_channel_namespace(apiId=api_id, name=longest)["channelNamespace"]["name"]
    assert got == longest, f"GetChannelNamespace returned name {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
