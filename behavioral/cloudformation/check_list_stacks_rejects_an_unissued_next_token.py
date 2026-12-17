"""list-stacks-rejects-an-unissued-next-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stacks-rejects-an-unissued-next-token"
GROUP = "pagination"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtbWFya2Vy"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _stack_status(cfn, stack_id):
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _settle(cfn, stack_id, ctx, *, settled):
    """Poll a stack until its status leaves the in-progress set; return that status."""
    budget = min(600.0, max(30.0, (ctx.time_left() or 600.0) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status = _stack_status(cfn, stack_id)
        if status in settled:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id, ctx):
    cfn.delete_stack(StackName=stack_id)
    end = _settle(cfn, stack_id, ctx, settled={"DELETE_COMPLETE", "DELETE_FAILED"})
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {end!r}")


def _walk(cfn, **kw):
    """Every ListStacks page, following NextToken by hand, as a list of StackId lists."""
    pages, token = [], None
    for _ in range(200):
        req = dict(kw, NextToken=token) if token else dict(kw)
        resp = cfn.list_stacks(**req)
        pages.append([s["StackId"] for s in resp["StackSummaries"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListStacks kept issuing NextToken past 200 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStacks lists each stack the caller created exactly once, a NextToken the service never
    issued is refused with ValidationError instead of a page, and the listing still answers after.
    """
    cfn = ctx.client("cloudformation")
    names = [ctx.unique_name("sim2real-lspage-") for _ in range(3)]
    own = []
    for name in names:
        stack_id = cfn.create_stack(
            StackName=name, TemplateBody=_BODY,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["StackId"]
        ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid, ctx))
        own.append(stack_id)
    for stack_id in own:
        end = _settle(cfn, stack_id, ctx, settled={"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE"})
        assert end == "CREATE_COMPLETE", f"stack creation ended {end!r}, expected 'CREATE_COMPLETE'"

    deadline = time.monotonic() + 60
    while True:
        pages = _walk(cfn, StackStatusFilter=["CREATE_COMPLETE"])
        flat = [sid for page in pages for sid in page]
        counts = {sid: flat.count(sid) for sid in own}
        if all(counts.values()) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(counts.values()) == [1, 1, 1], (
        f"across {len(pages)} page(s) the three created stacks were listed {sorted(counts.values())!r} "
        "times, expected once each"
    )

    got = _refusal(lambda: cfn.list_stacks(
        StackStatusFilter=["CREATE_COMPLETE"], NextToken=_FORGED_TOKEN))
    want = ("ValidationError", f"{_FORGED_TOKEN} is not a valid NextToken")
    assert got == want, f"an unissued NextToken answered {got!r}, expected {want!r}"

    again = [sid for page in _walk(cfn, StackStatusFilter=["CREATE_COMPLETE"]) for sid in page]
    assert all(sid in again for sid in own), (
        f"after the refused token, {sum(sid in again for sid in own)} of 3 created stacks listed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
