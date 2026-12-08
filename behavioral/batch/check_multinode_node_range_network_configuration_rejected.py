"""multinode-node-range-network-configuration-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'multinode-node-range-network-configuration-rejected'
GROUP = 'job-definition-validation'
SERVICES = ['batch']

_ARN = re.compile(r"arn:aws[a-z-]*:batch:[a-z0-9-]+:\d{12}:job-definition/[A-Za-z0-9_-]{1,128}:\d+")
_TRAILER = re.compile(r", RequestId: [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NOT_FOR_EC2 = "Error executing request, Exception : networkConfiguration not applicable for EC2."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _without_request_id(message: str) -> str:
    """The message with its per-request ``, RequestId: <uuid>`` trailer removed."""
    match = _TRAILER.search(message)
    assert match and match.end() == len(message), (
        f"message does not end in a RequestId trailer: {message!r}"
    )
    return message[: match.start()]


def _node_properties(network: dict | None) -> dict:
    container = {
        "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
        "command": ["echo", "node"],
        "resourceRequirements": [
            {"type": "VCPU", "value": "1"},
            {"type": "MEMORY", "value": "512"},
        ],
    }
    if network is not None:
        container["networkConfiguration"] = network
    return {
        "numNodes": 2,
        "mainNode": 0,
        "nodeRangeProperties": [{"targetNodes": "0:1", "container": container}],
    }


def _register_refused(ctx, batch, name: str, network: dict) -> tuple[str, str]:
    """The (code, message) refusing a multinode definition whose node range carries ``network``.

    A definition the call wrongly registers is deregistered at cleanup before this raises.
    """
    try:
        result = batch.register_job_definition(
            jobDefinitionName=name,
            type="multinode",
            nodeProperties=_node_properties(network),
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    leaked = result.get("jobDefinitionArn")
    if leaked:
        ctx.on_cleanup(_teardown(lambda a=leaked: batch.deregister_job_definition(jobDefinition=a)))
    raise AssertionError(f"expected the definition to be refused, but it registered: {result!r}")


def _revisions(batch, name: str) -> list[dict]:
    found = []
    for page in batch.get_paginator("describe_job_definitions").paginate(jobDefinitionName=name):
        found.extend(page["jobDefinitions"])
    return found


def _poll_revisions(ctx, batch, name: str, want: int) -> list[dict]:
    """The name's definitions once ``want`` of them are visible, within the check's time left."""
    deadline = time.monotonic() + min(60.0, max(ctx.time_left() - 30.0, 5.0))
    while True:
        found = _revisions(batch, name)
        if len(found) >= want or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A multinode node range on EC2 refuses a container networkConfiguration whose assignPublicIp
    is PUBLIC (outside ENABLED and DISABLED) or the legal DISABLED alike, with one message, and
    stores nothing; the same range without networkConfiguration registers as revision 1.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_NetworkConfiguration.html
    """
    batch = ctx.client("batch")
    name = ctx.unique_name("sim2real-behav-batch-mnpnet-")

    for value in ("PUBLIC", "DISABLED"):
        code, message = _register_refused(ctx, batch, name, {"assignPublicIp": value})
        assert code == "ClientException", (
            f"assignPublicIp {value!r} in a node range was refused with {code!r}: {message!r}"
        )
        assert _without_request_id(message) == _NOT_FOR_EC2, (
            f"assignPublicIp {value!r} in a node range was refused with message {message!r}"
        )

    before = _revisions(batch, name)
    assert before == [], f"the refused registrations left definitions behind: {before!r}"

    registered = batch.register_job_definition(
        jobDefinitionName=name,
        type="multinode",
        nodeProperties=_node_properties(None),
        tags={"sim2real": CHECK},
    )
    arn = registered["jobDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: batch.deregister_job_definition(jobDefinition=a)))
    assert _ARN.fullmatch(arn) and arn.endswith(f"/{name}:1"), (
        f"RegisterJobDefinition returned an ARN of unexpected form: {arn!r}"
    )
    assert registered["revision"] == 1, (
        f"the first accepted registration got revision {registered['revision']!r}, expected 1"
    )

    after = _poll_revisions(ctx, batch, name, 1)
    assert [(d["revision"], d["status"]) for d in after] == [(1, "ACTIVE")], (
        f"the name holds {[(d['revision'], d['status']) for d in after]!r}, expected one ACTIVE rev 1"
    )
    ranges = after[0]["nodeProperties"]["nodeRangeProperties"]
    assert [r["targetNodes"] for r in ranges] == ["0:1"], f"node ranges read back as {ranges!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
