"""stream-policy-statement-validation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-policy-statement-validation-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_ARN = r"^arn:(aws[a-z-]*):kinesis:[a-z0-9-]+:\d{12}:stream/[A-Za-z0-9_.-]+$"
_READ = "kinesis:DescribeStreamSummary"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s: float = 30.0) -> float:
    """A poll deadline: what the runner leaves, less room for cleanup, never under the floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 60.0)


def _arn_when_active(kin, name: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        summary = kin.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]
        if summary["StreamStatus"] == "ACTIVE":
            return summary["StreamARN"]
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {summary['StreamStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _doc(statements, **top) -> str:
    doc = {"Version": "2012-10-17", "Statement": statements}
    doc.update(top)
    return json.dumps({k: v for k, v in doc.items() if v is not None}, separators=(",", ":"))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy validates each statement field and names the fault in its message,
    storing nothing; a statement with Effect spelled 'allow' is stored and reads back as 'Allow'.
    """
    kin = ctx.client("kinesis")
    stream = ctx.unique_name("sim2real-polcheck-")
    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True),
        "ResourceNotFoundException",
    ))
    arn = _arn_when_active(kin, stream, _budget(ctx))
    shape = re.fullmatch(_ARN, arn)
    assert shape, f"StreamARN has an unexpected shape: {arn!r}"
    root = f"arn:{shape.group(1)}:iam::{ctx.account}:root"

    def stmt(**over) -> dict:
        base = {"Effect": "Allow", "Principal": {"AWS": root}, "Action": [_READ], "Resource": arn}
        base.update(over)
        return {k: v for k, v in base.items() if v is not None}

    def without(field: str, **over) -> dict:
        s = stmt(**over)
        s.pop(field)
        return s

    cases = {
        "resource-star": _doc([stmt(Resource="*")]),
        "action-kinesis-star": _doc([stmt(Action=["kinesis:*"])]),
        "action-kinesis-get-star": _doc([stmt(Action=["kinesis:Get*"])]),
        "action-star": _doc([stmt(Action=["*"])]),
        "action-logs": _doc([stmt(Action=["logs:PutLogEvents"])]),
        "no-version": _doc([stmt()], Version=None),
        "version-unknown": _doc([stmt()], Version="2012-10-18"),
        "no-resource": _doc([without("Resource")]),
        "not-action": _doc([without("Action", NotAction=[_READ])]),
        "no-principal": _doc([without("Principal")]),
        "statement-empty": _doc([]),
        "no-effect": _doc([without("Effect")]),
        "no-action": _doc([without("Action")]),
        "action-empty": _doc([stmt(Action=[])]),
    }
    def located(policy: str, fault: str) -> str:
        # The column is the 1-based offset of the first statement's opening brace.
        column = policy.index('"Statement":[') + len('"Statement":[') + 1
        return (
            "Policy validation error: Resource policy contains invalid statement at "
            f"line 1, column {column}: {fault}"
        )

    invalid = "The resource policy cannot contain invalid actions: "
    messages = {
        "resource-star": located(
            cases["resource-star"],
            "The resource policy's resource must be the same as the resource ARN.",
        ),
        "action-kinesis-star": located(cases["action-kinesis-star"], invalid + "[kinesis:*]."),
        "action-kinesis-get-star": located(
            cases["action-kinesis-get-star"], invalid + "[kinesis:Get*]."
        ),
        "action-star": located(cases["action-star"], invalid + "[*]."),
        "action-logs": located(
            cases["action-logs"],
            "Action field includes AWS services that are inconsistent with specified vendor",
        ),
        "no-version": "Policy validation error: Missing required field Version",
        "version-unknown": "Policy validation error: The policy must contain a valid version string",
        "no-resource": "Policy validation error: Missing required field Resource",
        "not-action": "Policy validation error: Has prohibited field NotAction",
        "no-principal": "Policy validation error: Missing required field Principal",
        "statement-empty": "Policy validation error: Could not parse the policy: Statement is empty!",
        "no-effect": "Policy validation error: Missing required field Effect",
        "no-action": "Policy validation error: Missing required field Action",
        "action-empty": "Policy validation error: Missing required field Action cannot be empty!",
    }
    expected = {k: ("InvalidArgumentException", m) for k, m in messages.items()}

    observed = {
        k: _refusal(lambda p=p: kin.put_resource_policy(ResourceARN=arn, Policy=p))
        for k, p in cases.items()
    }
    wrong = {k: observed[k] for k in cases if observed[k] != expected[k]}
    assert not wrong, f"refusals differing from the expected code and message: {wrong!r}"

    stored = kin.get_resource_policy(ResourceARN=arn)["Policy"]
    assert stored == "{}", f"after only refused requests the stream holds a policy: {stored!r}"

    accepted = _doc([stmt(Effect="allow")])
    kin.put_resource_policy(ResourceARN=arn, Policy=accepted)
    stored = json.loads(kin.get_resource_policy(ResourceARN=arn)["Policy"])
    effects = [s.get("Effect") for s in stored.get("Statement", [])]
    # The lower-case Effect is accepted and read back in its canonical spelling.
    assert effects == ["Allow"], f"the stored policy carries Effect values {effects!r}"
    assert stored["Statement"][0].get("Resource") == arn, (
        f"the stored statement names Resource {stored['Statement'][0].get('Resource')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
