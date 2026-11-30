"""list-assets-rejects-a-next-token-it-never-issued."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-assets-rejects-a-next-token-it-never-issued"
GROUP = "pagination"
SERVICES = ["devops-agent"]

_FORGED_TOKEN = "this-token-was-never-issued-by-list-assets"

_SPACE_ID = re.compile(r"[a-zA-Z0-9-]{1,64}")
_ASSET_ID = re.compile(r"[a-zA-Z0-9_.-]{1,128}")


def _shaped(value, pattern: re.Pattern, what: str) -> str:
    """value, once it is a string matching the model's pattern for ``what``."""
    assert isinstance(value, str) and pattern.fullmatch(value), f"{what} is not a model-shaped id: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_attachment(client, space_id: str, label: str) -> str:
    body = f"attachment {label}\n"
    return _shaped(client.create_asset(
        agentSpaceId=space_id, assetType="attachment",
        metadata={"filename": f"{label}.txt", "extension": "txt", "size": len(body.encode())},
        content={"file": {"path": f"{label}.txt", "body": {"text": body}}},
    )["asset"]["assetId"], _ASSET_ID, f"{label} assetId")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssets refuses a nextToken it never issued, while the token it issued for the same space
    resumes the listing and returns the asset the first page left out.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/APIReference/API_ListAssets.html
    """
    client = ctx.client("devops-agent")
    space_id = _shaped(client.create_agent_space(
        name=ctx.unique_name("sim2real-devops-asset-token-"), tags={"sim2real": "asset-token"},
    )["agentSpace"]["agentSpaceId"], _SPACE_ID, "agentSpaceId")
    ctx.on_cleanup(_teardown(lambda: client.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    first = _make_attachment(client, space_id, "first")
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=first),
                             "ResourceNotFoundException"))
    second = _make_attachment(client, space_id, "second")
    ctx.on_cleanup(_teardown(lambda: client.delete_asset(agentSpaceId=space_id, assetId=second),
                             "ResourceNotFoundException"))
    mine = {first, second}

    deadline = time.monotonic() + 60
    while True:
        whole = {item["assetId"] for item in client.list_assets(agentSpaceId=space_id, maxResults=100)["items"]}
        if mine <= whole:
            break
        assert time.monotonic() < deadline, f"the space lists {len(whole)} assets without both of its own"
        time.sleep(1)

    page = client.list_assets(agentSpaceId=space_id, maxResults=1)
    issued = page.get("nextToken")
    assert issued, f"a one-item page of a space with {len(whole)} assets issued no nextToken"
    first_page = {item["assetId"] for item in page["items"]}
    resumed = {
        item["assetId"]
        for item in client.list_assets(agentSpaceId=space_id, maxResults=1, nextToken=issued)["items"]
    }
    assert resumed, "the page the issued nextToken returned holds no asset"
    assert not resumed & first_page, "the page the issued nextToken returned repeats the first page's asset"

    code, message = _refusal(
        lambda: client.list_assets(agentSpaceId=space_id, maxResults=1, nextToken=_FORGED_TOKEN)
    )
    assert (code, message) == ("ValidationException", "The provided NextToken is invalid or corrupted."), (
        f"a never-issued nextToken was refused with {code!r}: {message!r}"
    )

    walked: list[str] = []
    for _ in range(20):
        assert len(page["items"]) <= 1, f"maxResults=1 returned {len(page['items'])} assets"
        walked.extend(item["assetId"] for item in page["items"])
        token = page.get("nextToken")
        if not token:
            break
        page = client.list_assets(agentSpaceId=space_id, maxResults=1, nextToken=token)
    else:
        raise AssertionError(f"ListAssets still issued a nextToken after 20 pages of one ({len(walked)} seen)")
    assert len(walked) == len(set(walked)), f"the issued tokens repeated an asset: {walked!r}"
    # The service may add its own asset to a new space at any moment, so the walk is compared
    # with a listing read after it, which holds everything the walk could have seen.
    later = {item["assetId"] for item in client.list_assets(agentSpaceId=space_id, maxResults=100)["items"]}
    assert set(walked) <= later, (
        f"the issued tokens walked {len(set(walked) - later)} asset(s) a later listing does not hold"
    )
    assert mine <= set(walked), f"the walk left out the space's own assets: {sorted(mine - set(walked))!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
