"""start-import-job-missing-required-headers-rejected."""
from __future__ import annotations

import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-import-job-missing-required-headers-rejected"
GROUP = "quick-response-import"
SERVICES = ["qconnect"]

# The columns a quick response import file must carry, in the order the refusal lists them.
_REQUIRED = ["Name", "Routing Profile(s)", "Channel", "Content"]


def _budget(ctx, cap_s: float, reserve_s: float) -> float:
    """``cap_s`` cut to the time left less ``reserve_s``, at least 5 s; ``cap_s`` when unbounded."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` the call is refused with; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _upload_csv(ctx, qc, kb_id: str, body: bytes) -> str:
    """Upload ``body`` as a CSV through the presigned URL the service hands out; return its uploadId."""
    slot = qc.start_content_upload(knowledgeBaseId=kb_id, contentType="text/csv")
    url, route = ctx.endpoint_route(slot["url"])
    req = urllib.request.Request(url, data=body, method="PUT", headers={**slot["headersToInclude"], **route})
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200, f"the upload PUT answered {resp.status}"
    return slot["uploadId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """StartImportJob reads the uploaded CSV at once and refuses one lacking required columns,
    naming the required and received headers; the file's row never becomes a quick response.
    """
    qc = ctx.client("qconnect")
    kb_id = qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-imp-kb-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget(ctx, 120.0, 30)
    kb_status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    while kb_status not in ("ACTIVE", "CREATE_FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        kb_status = qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
    assert kb_status == "ACTIVE", f"knowledge base settled in {kb_status!r}, expected 'ACTIVE'"

    sent = ["Name", "Content", "Description"]
    row_name = ctx.unique_name("sim2real-qc-imported-")
    body = (",".join(sent) + "\n" + f"{row_name},Your refund is on its way,refund notice\n").encode()
    upload_id = _upload_csv(ctx, qc, kb_id, body)

    got = _refusal(
        lambda: qc.start_import_job(knowledgeBaseId=kb_id, importJobType="QUICK_RESPONSES", uploadId=upload_id)
    )
    expected = (
        "ValidationException",
        f"One or more required headers [{', '.join(_REQUIRED)}] are missing from received headers "
        f"[{', '.join(sent)}]",
    )
    assert got == expected, f"an import file without the required columns answered {got!r}, expected {expected!r}"

    # The refused row's name is still free: the single-item path takes it, and the listing then
    # holds that one quick response and nothing from the file.
    made = qc.create_quick_response(
        knowledgeBaseId=kb_id,
        name=row_name,
        content={"content": "Your refund is on its way"},
        tags={"sim2real": CHECK},
    )["quickResponse"]["quickResponseId"]
    ctx.on_cleanup(
        _teardown(
            lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=made),
            "ResourceNotFoundException",
        )
    )
    deadline = time.monotonic() + _budget(ctx, 60.0, 30)
    names = [q["name"] for q in qc.list_quick_responses(knowledgeBaseId=kb_id)["quickResponseSummaries"]]
    while row_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = [q["name"] for q in qc.list_quick_responses(knowledgeBaseId=kb_id)["quickResponseSummaries"]]
    assert names == [row_name], f"the listing holds {len(names)} quick response(s), expected only the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
