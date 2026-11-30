"""list-asset-types-rejects-next-token-it-never-issued."""
from __future__ import annotations

import base64
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-types-rejects-next-token-it-never-issued"
GROUP = "asset-paging"
SERVICES = ["devops-agent"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListAssetTypes resumes from a nextToken it issued, but refuses one it never issued with a
    ValidationException, and the same listing without that token still succeeds.
    """
    client = ctx.client("devops-agent")

    first = client.list_asset_types(maxResults=1)
    assert len(first["items"]) == 1, f"maxResults=1 returned {first['items']!r}"
    issued = first.get("nextToken")
    assert issued, f"a one-item page of a multi-type catalog carried no nextToken: {first!r}"
    second = client.list_asset_types(maxResults=1, nextToken=issued)
    assert len(second["items"]) == 1, f"the issued token's page held {second['items']!r}"
    assert second["items"][0]["assetType"] != first["items"][0]["assetType"], (
        f"the issued token repeated the first page: {first['items']!r} then {second['items']!r}"
    )

    forged = base64.b64encode(uuid.uuid4().bytes).decode().rstrip("=")
    got = _refusal(lambda: client.list_asset_types(maxResults=1, nextToken=forged))
    assert got == ("ValidationException", "Invalid pagination token"), (
        f"forged nextToken answered {got!r}"
    )

    again = client.list_asset_types(maxResults=1)
    assert again["items"] == first["items"], (
        f"the first page changed after the refused call: {first['items']!r} -> {again['items']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
