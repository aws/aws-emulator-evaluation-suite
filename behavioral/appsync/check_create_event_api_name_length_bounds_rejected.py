"""create-event-api-name-length-bounds-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-api-name-length-bounds-rejected"
GROUP = "event-api"
SERVICES = ["appsync"]

_IAM_ONLY = [{"authType": "AWS_IAM"}]
_EVENTS = {
    "authProviders": _IAM_ONLY,
    "connectionAuthModes": _IAM_ONLY,
    "defaultPublishAuthModes": _IAM_ONLY,
    "defaultSubscribeAuthModes": _IAM_ONLY,
}
_MAX_NAME = 50


def _drop_api(appsync, api_id: str) -> None:
    try:
        appsync.delete_api(apiId=api_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refused_create(ctx, appsync, name: str) -> tuple[str, str]:
    """(code, message) of a CreateApi expected to fail; an accepted API is torn down, then fails."""
    try:
        made = appsync.create_api(name=name, eventConfig=_EVENTS, tags={"sim2real": CHECK})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    api_id = made["api"]["apiId"]
    ctx.on_cleanup(lambda aid=api_id: _drop_api(appsync, aid))
    raise AssertionError(f"CreateApi accepted a {len(name)}-character name: {made['api']!r}")


def _api_names(appsync) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = appsync.list_apis(**kwargs)
        names.update(a["name"] for a in page.get("apis", []))
        token = page.get("nextToken")
        if not token:
            return names
        kwargs = {"nextToken": token}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Event API name of exactly 50 characters is accepted while 51 and 0 characters are
    refused as validation errors, and neither refused name ever appears among the APIs.
    """
    appsync = ctx.client("appsync")
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    stem = ctx.unique_name("sim2real-len-")
    at_limit = stem + "n" * (_MAX_NAME - len(stem))
    past_limit = at_limit + "m"
    assert len(at_limit) == _MAX_NAME, f"built a {len(at_limit)}-character name"

    made = appsync.create_api(name=at_limit, eventConfig=_EVENTS, tags={"sim2real": CHECK})["api"]
    api_id = made["apiId"]
    ctx.on_cleanup(lambda: _drop_api(appsync, api_id))
    fetched = appsync.get_api(apiId=api_id)["api"]
    assert fetched["name"] == at_limit, (
        f"GetApi returned name {fetched['name']!r} for the 50-character name {at_limit!r}"
    )

    long_refusal = _refused_create(ctx, appsync, past_limit)
    assert long_refusal == (
        "ValidationException",
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_NAME}",
    ), (
        f"a 51-character name was refused with {long_refusal!r}"
    )

    empty_refusal = _refused_create(ctx, unchecked, "")
    assert empty_refusal == (
        "ValidationException",
        "2 validation errors detected: Value at 'name' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1; Value at 'name' failed to "
        r"satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9_\-\ ]+",
    ), (
        f"an empty name was refused with {empty_refusal!r}"
    )

    names = _api_names(appsync)
    assert at_limit in names, "ListApis does not list the API created with a 50-character name"
    assert past_limit not in names, "ListApis lists an API under the refused 51-character name"
    assert "" not in names, "ListApis lists an API with an empty name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
