"""list-memory-extraction-jobs-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-memory-extraction-jobs-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_ABSENT = "ResourceNotFoundException"


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` draws; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _until(read, ok, *, limit_s: float, what: str):
    """Read until ``ok`` holds, pausing 2 s between reads; raise with the last value at the limit."""
    stop = time.monotonic() + limit_s
    value = read()
    while not ok(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {limit_s:.0f}s; last read {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _state(control, memory_id: str):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ABSENT:
            return None
        raise


def _remove(control, memory_id: str) -> None:
    """Delete the memory once it leaves CREATING, then wait until it reads as gone."""
    _until(lambda: _state(control, memory_id), lambda s: s != "CREATING",
           limit_s=300, what="the memory leaving CREATING")
    try:
        control.delete_memory(memoryId=memory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _ABSENT:
            raise
    _until(lambda: _state(control, memory_id), lambda s: s is None,
           limit_s=300, what="the memory deletion")


def _never_issued(memory_id: str) -> str:
    """A token of plausible shape that this memory's listing never handed out."""
    body = json.dumps({"memory": memory_id, "after": "job-0000000042"}, separators=(",", ":"))
    return base64.urlsafe_b64encode(body.encode()).decode().rstrip("=")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListMemoryExtractionJobs on a new memory answers one empty page with no nextToken, and refuses
    a nextToken it never issued with ValidationException while the same call without a token keeps
    answering that empty page. Only the refusal is graded: no issued token is followed.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    name = "sim2real_" + ctx.unique_name("xjobs").replace("-", "_")
    memory_id = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK},
    )["memory"]["id"]
    ctx.on_cleanup(lambda mid=memory_id: _remove(control, mid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), (
        f"CreateMemory answered an id of {len(memory_id)} chars that is not '<name>-<10 alphanumerics>'"
    )
    settled = _until(lambda: _state(control, memory_id), lambda s: s != "CREATING",
                     limit_s=300, what="the memory leaving CREATING")
    assert settled == "ACTIVE", f"the new memory settled in {settled!r}, expected 'ACTIVE'"

    first = data.list_memory_extraction_jobs(memoryId=memory_id, maxResults=5)
    assert first["jobs"] == [], f"a memory with no events listed extraction jobs {first['jobs']!r}"
    assert "nextToken" not in first, (
        f"the only page of an empty listing carried a nextToken of {len(first['nextToken'])} chars"
    )

    token = _never_issued(memory_id)
    got = _refused(lambda: data.list_memory_extraction_jobs(
        memoryId=memory_id, maxResults=5, nextToken=token))
    assert got == ("ValidationException", "Invalid next token"), (
        f"ListMemoryExtractionJobs with a nextToken it never issued answered {got!r}"
    )

    again = data.list_memory_extraction_jobs(memoryId=memory_id, maxResults=5)
    assert again["jobs"] == [] and "nextToken" not in again, (
        f"after the refused page the listing answered {again!r}, expected one empty page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
