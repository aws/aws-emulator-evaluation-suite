"""create-stack-set-repeated-token-returns-same-stack-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-set-repeated-token-returns-same-stack-set"
GROUP = "stack-sets"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _named(cfn, name: str) -> list:
    rows, token = [], None
    while True:
        kwargs = {"Status": "ACTIVE", **({"NextToken": token} if token else {})}
        page = cfn.list_stack_sets(**kwargs)
        rows.extend(s for s in page.get("Summaries", []) if s["StackSetName"] == name)
        token = page.get("NextToken")
        if not token:
            return rows


def _until_present(read, *, budget_s: float = 60.0):
    """Re-read a listing until it shows the item: a list read just after a write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = read()
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateStackSet resent with the same ClientRequestToken and parameters returns the first
    StackSetId and makes no second stack set; the same name under a fresh token is refused, and
    once deleted the stack set is refused by DescribeStackSet and UpdateStackSet."""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-ss-token-")
    token = ctx.unique_name("sim2real-tok-")
    request = {
        "StackSetName": name, "TemplateBody": _BODY, "ClientRequestToken": token,
        "Description": "one marker handle", "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }

    first = cfn.create_stack_set(**request)["StackSetId"]
    ctx.on_cleanup(_teardown(lambda: cfn.delete_stack_set(StackSetName=name), "StackSetNotFoundException"))
    assert re.fullmatch(rf"{re.escape(name)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", first), (
        f"StackSetId is not <name>:<uuid>: {re.sub(r'[0-9a-f]', 'x', first.replace(name, '<name>'))!r}"
    )

    again = cfn.create_stack_set(**request)["StackSetId"]
    assert again == first, "a repeated CreateStackSet with the same token returned a different StackSetId"

    described = cfn.describe_stack_set(StackSetName=name)["StackSet"]
    assert described["StackSetId"] == first, "DescribeStackSet names a StackSetId other than the first create's"
    assert described["Description"] == "one marker handle", (
        f"DescribeStackSet returned Description {described.get('Description')!r}"
    )
    assert described["Status"] == "ACTIVE", f"the stack set is {described['Status']!r}, not ACTIVE"

    listed = _until_present(lambda: _named(cfn, name))
    assert [s["StackSetId"] for s in listed] == [first], (
        f"ListStackSets holds {len(listed)} active stack set(s) under the name, expected exactly the first"
    )

    fresh = dict(request, ClientRequestToken=ctx.unique_name("sim2real-tok-"))
    code, message = _error(lambda: cfn.create_stack_set(**fresh))
    assert code == "NameAlreadyExistsException", f"the same name under a new token gave {code!r}: {message!r}"
    assert message == "StackSet already exists.", f"unexpected message: {message!r}"

    after = _named(cfn, name)
    assert [s["StackSetId"] for s in after] == [first], (
        f"after the refused create ListStackSets holds {len(after)} stack set(s) under the name"
    )

    cfn.delete_stack_set(StackSetName=name)
    gone = ("StackSetNotFoundException", "StackSet <name> not found")
    code, message = _error(lambda: cfn.describe_stack_set(StackSetName=name))
    got = (code, message.replace(name, "<name>"))
    assert got == gone, f"describing the deleted stack set gave {got!r}"
    code, message = _error(lambda: cfn.update_stack_set(StackSetName=name, TemplateBody=_BODY))
    got = (code, message.replace(name, "<name>"))
    assert got == gone, f"updating the deleted stack set gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
