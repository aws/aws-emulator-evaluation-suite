"""describe-query-definitions-folder-prefix-slash-forms-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-query-definitions-folder-prefix-slash-forms-rejected"
GROUP = "query-definitions"
SERVICES = ["logs"]

_SLASH_RULE = (
    "QueryNamePrefix parameter can not starts or ends with '/' and must not contains "
    "consecutive '/'"
)
_SLASH_HEAD = (
    f"{_SLASH_RULE} (Service: AWSLogs; Status Code: 400; Error Code: InvalidParameterException; "
    "Request ID: "
)
_SLASH_TAIL = "; Proxy: null)"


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


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _ids_under(logs, prefix: str) -> set:
    """The ids of every saved query listed under ``prefix``."""
    out, token = set(), None
    while True:
        kwargs = {"queryDefinitionNamePrefix": prefix}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_query_definitions(**kwargs)
        out.update(q["queryDefinitionId"] for q in page["queryDefinitions"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A saved-query name prefix that starts or ends with "/" or holds "//" is refused with
    InvalidParameterException, while the same folder path written without them lists the query.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeQueryDefinitions.html
    """
    logs = ctx.client("logs")
    root = ctx.unique_name("sim2real-qslash-")
    folder = f"{root}/ops"
    qid = logs.put_query_definition(
        name=f"{folder}/errors", queryString="fields @message | filter @message like /ERROR/"
    )["queryDefinitionId"]
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_query_definition(queryDefinitionId=qid), "ResourceNotFoundException",
    ))

    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(60.0, left - 30.0))
    listed = _ids_under(logs, folder)
    while qid not in listed:
        assert time.monotonic() < deadline, f"folder {folder!r} never listed the saved query"
        time.sleep(1.0)
        listed = _ids_under(logs, folder)
    assert listed == {qid}, f"folder {folder!r} lists {len(listed)} queries, expected only its own"

    for bad in (f"{folder}/", f"/{folder}", f"{root}//ops"):
        got = _refused(lambda p=bad: logs.describe_query_definitions(queryDefinitionNamePrefix=p))
        code, msg = got
        # The message carries the request id between the rule and its closing details.
        assert code == "InvalidParameterException" and msg.startswith(_SLASH_HEAD) and (
            msg.endswith(_SLASH_TAIL)
        ), f"prefix {bad!r} answered {got!r}"

    assert _ids_under(logs, root) == {qid}, "the root folder no longer lists the saved query"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
