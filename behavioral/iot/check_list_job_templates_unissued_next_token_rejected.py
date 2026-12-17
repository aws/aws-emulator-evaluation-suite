"""list-job-templates-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-job-templates-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

# Well-formed base64 that no ListJobTemplates response ever handed out.
_UNISSUED_TOKEN = "dW5pc3N1ZWQtcGFnaW5nLXRva2Vu"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListJobTemplates refuses a nextToken it never issued with InvalidRequestException, while
    the token a previous page returned keeps paging, so a client cannot forge a resume position.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListJobTemplates.html
    """
    iot = ctx.client("iot")
    base = ctx.unique_name("sim2real-tokjt-")
    for i in range(2):
        template_id = f"{base}-{i}"
        iot.create_job_template(
            jobTemplateId=template_id,
            description=f"token template {i}",
            document=json.dumps({"step": i}),
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(
            lambda t=template_id: iot.delete_job_template(jobTemplateId=t),
            "ResourceNotFoundException",
        ))

    deadline = time.monotonic() + 60
    while True:
        first = iot.list_job_templates(maxResults=1)
        issued = first.get("nextToken")
        second = iot.list_job_templates(maxResults=1, nextToken=issued) if issued else None
        if second is not None and len(second["jobTemplates"]) == 1:
            break
        assert time.monotonic() < deadline, (
            f"after 60 s a one-item page over two templates gave {first!r}, then {second!r}"
        )
        time.sleep(2)

    got = _refusal(lambda: iot.list_job_templates(maxResults=1, nextToken=_UNISSUED_TOKEN))
    assert got == ("InvalidRequestException", "Next token is invalid."), f"unissued nextToken gave {got!r}"

    again = iot.list_job_templates(maxResults=1, nextToken=issued)
    assert [t["jobTemplateId"] for t in again["jobTemplates"]] == [
        t["jobTemplateId"] for t in second["jobTemplates"]
    ], (
        f"after the refusal the issued token returned {again['jobTemplates']!r}, "
        f"expected {second['jobTemplates']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
