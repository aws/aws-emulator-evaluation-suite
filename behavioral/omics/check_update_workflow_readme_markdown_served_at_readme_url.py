"""update-workflow-readme-markdown-served-at-readme-url."""
from __future__ import annotations

import io
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workflow-readme-markdown-served-at-readme-url"
GROUP = "state"
SERVICES = ["omics"]

_DEFINITION = """version 1.0

workflow pairsum {
  call add_pair
}

task add_pair {
  command <<<
    echo 3
  >>>
  output {
    String total = read_string(stdout())
  }
}
"""
_TAGS = {"sim2real": "update-workflow-readme"}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """UpdateWorkflow readmeMarkdown is what the workflow's readme URL serves, and a second update
    replaces it while the name, engine and storage type stay as they were.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/update-private-workflow.html
    Reference: https://docs.aws.amazon.com/omics/latest/api/API_UpdateWorkflow.html
    """
    omics = ctx.client("omics")
    name = ctx.unique_name("sim2real-behav-readme-wf-")
    created = omics.create_workflow(
        name=name,
        engine="WDL",
        definitionZip=_zip_definition(),
        storageType="DYNAMIC",
        requestId=str(uuid.uuid4()),
        tags=_TAGS,
    )
    wf_id = created["id"]
    ctx.on_cleanup(_teardown(lambda w=wf_id: _delete_and_wait(ctx, omics, w), "ResourceNotFoundException"))
    assert wf_id.isdigit(), f"workflow id should be all digits, got {len(wf_id)} chars"
    _until_active(ctx, omics, wf_id)

    first = f"# pair sum\n\nAdds two numbers ({uuid.uuid4().hex[:8]}).\n"
    omics.update_workflow(id=wf_id, readmeMarkdown=first)
    after_first = _until_active(ctx, omics, wf_id, need_readme=True)
    served = _fetch(ctx, after_first["readme"])
    assert served == first, f"readme URL served {served!r}, expected the markdown sent {first!r}"

    second = f"# pair sum, revised\n\n- input: two integers\n- output: {uuid.uuid4().hex[:8]}\n"
    omics.update_workflow(id=wf_id, readmeMarkdown=second)
    after_second = _until_active(ctx, omics, wf_id, need_readme=True)
    served = _fetch(ctx, after_second["readme"])
    assert served == second, f"after a second update the readme URL served {served!r}, expected {second!r}"
    kept = (after_second["name"], after_second["engine"], after_second["storageType"])
    assert kept == (name, "WDL", "DYNAMIC"), (
        f"a readme-only update changed name/engine/storageType to {kept[1:]!r} (name equal: {kept[0] == name})"
    )

    omics.delete_workflow(id=wf_id)
    _until_gone(ctx, omics, wf_id)
    code, message = _refusal(lambda: omics.update_workflow(id=wf_id, readmeMarkdown=first))
    assert code == "ResourceNotFoundException", f"UpdateWorkflow on the deleted workflow answered {code!r}"
    assert message.startswith("Workflow ") and message.endswith(" not found"), (
        f"UpdateWorkflow on the deleted workflow answered a message of {len(message)} chars"
        " outside the template 'Workflow <id> not found'"
    )


def _zip_definition() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _DEFINITION)
    return buf.getvalue()


def _fetch(ctx, published: str) -> str:
    resp = requests.get(ctx.endpoint_url(published), verify=ctx.http_verify, timeout=30)
    assert resp.status_code == 200, f"readme URL answered HTTP {resp.status_code}"
    return resp.content.decode("utf-8")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    budget = cap if left is None else max(20.0, min(cap, left - 30.0))
    return time.monotonic() + budget


def _until_active(ctx, omics, wf_id: str, need_readme: bool = False) -> dict:
    """GetWorkflow polled until ACTIVE; with need_readme it exports README and waits for its URL."""
    end = _deadline(ctx, 300.0)
    while True:
        got = omics.get_workflow(id=wf_id, export=["README"]) if need_readme else omics.get_workflow(id=wf_id)
        if got["status"] == "FAILED":
            raise AssertionError(f"workflow reached FAILED: {got.get('statusMessage')!r}")
        if got["status"] == "ACTIVE" and (not need_readme or got.get("readme")):
            return got
        if time.monotonic() > end:
            raise AssertionError(
                f"workflow still {got['status']!r} (readme present: {bool(got.get('readme'))}) at the deadline"
            )
        time.sleep(2)


def _until_gone(ctx, omics, wf_id: str) -> None:
    end = _deadline(ctx, 300.0)
    while True:
        try:
            status = omics.get_workflow(id=wf_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"deleted workflow still reads as {status!r} at the deadline")
        time.sleep(2)


def _delete_and_wait(ctx, omics, wf_id: str) -> None:
    omics.delete_workflow(id=wf_id)
    _until_gone(ctx, omics, wf_id)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal call() draws; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
