"""list-journal-records-rejects-next-token-it-never-issued."""
from __future__ import annotations

import base64
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-journal-records-rejects-next-token-it-never-issued"
GROUP = "journal-paging"
SERVICES = ["devops-agent"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, expected a refusal: {answer!r}")


def _space_cleanup(client, space_id: str):
    def _drop() -> None:
        try:
            client.delete_agent_space(agentSpaceId=space_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _drop


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListJournalRecords refuses a nextToken it never issued, a made-up string or a token another
    listing issued, with a ValidationException, while the same call without it lists no records.
    """
    client = ctx.client("devops-agent")
    space_id = client.create_agent_space(
        name=ctx.unique_name("sim2real-dagent-journal-"), tags={"sim2real": "journal-paging"},
    )["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_space_cleanup(client, space_id))
    execution_id = f"exec-{uuid.uuid4()}"

    baseline = client.list_journal_records(agentSpaceId=space_id, executionId=execution_id)
    assert baseline["records"] == [], f"an execution never run has records: {baseline['records']!r}"
    assert "nextToken" not in baseline, f"an empty listing issued a nextToken: {baseline!r}"

    made_up = base64.b64encode(uuid.uuid4().bytes).decode().rstrip("=")
    got = _refusal(lambda: client.list_journal_records(
        agentSpaceId=space_id, executionId=execution_id, nextToken=made_up))
    assert got == ("ValidationException", "Invalid pagination token format"), (
        f"made-up nextToken answered {got!r}"
    )

    other_listing = client.list_asset_types(maxResults=1).get("nextToken")
    assert other_listing, "ListAssetTypes with maxResults=1 issued no nextToken"
    got = _refusal(lambda: client.list_journal_records(
        agentSpaceId=space_id, executionId=execution_id, nextToken=other_listing))
    assert got == ("ValidationException", "Invalid pagination token format"), (
        f"a nextToken issued by ListAssetTypes answered {got!r}"
    )

    again = client.list_journal_records(agentSpaceId=space_id, executionId=execution_id)
    assert again["records"] == [], f"records appeared after the refused calls: {again['records']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
