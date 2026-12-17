"""tag-resource-aws-prefixed-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-aws-prefixed-key-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_RESERVED = "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)"


def _refused_with(fn):
    """Code and message of a refused call; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _settled(bac, dataset_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = bac.get_dataset(datasetId=dataset_id)["status"]
        if state not in ("CREATING", "UPDATING"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"dataset did not settle within {budget_s}s; last status {state!r}")
        time.sleep(2.0)


def _remove(bac, dataset_id, attempts=8):
    """DeleteDataset; a busy dataset (ConflictException) is retried with backoff."""
    for attempt in range(attempts):
        try:
            bac.delete_dataset(datasetId=dataset_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a key with the reserved aws: prefix in any letter case and stores nothing,
    while a key that only starts with the letters aws is accepted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/tagging.html
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(ch for ch in ctx.unique_name("sim2realtagpfx") if ch.isalnum())[:48]
    made = bac.create_dataset(
        datasetName=name,
        schemaType="AGENTCORE_EVALUATION_PREDEFINED_V1",
        tags={"sim2real": CHECK},
    )
    dataset_id = made["datasetId"]
    ctx.on_cleanup(lambda did=dataset_id: _remove(bac, did))
    arn = made["datasetArn"]
    status = _settled(bac, dataset_id)
    assert status == "ACTIVE", f"dataset settled as {status!r}, expected 'ACTIVE'"

    bac.tag_resource(resourceArn=arn, tags={"awsowner": "team-a"})

    lower = _refused_with(lambda: bac.tag_resource(resourceArn=arn, tags={"aws:owner": "team-b"}))
    assert lower == ("BadRequestException", _RESERVED), (
        f"TagResource with key 'aws:owner' returned {lower!r}, expected {('BadRequestException', _RESERVED)!r}"
    )
    mixed = _refused_with(lambda: bac.tag_resource(resourceArn=arn, tags={"AwS:owner": "team-c"}))
    assert mixed == ("BadRequestException", _RESERVED), (
        f"TagResource with key 'AwS:owner' returned {mixed!r}, expected {('BadRequestException', _RESERVED)!r}"
    )

    stored = bac.list_tags_for_resource(resourceArn=arn)["tags"]
    expected = {"sim2real": CHECK, "awsowner": "team-a"}
    assert stored == expected, f"stored tags are {stored!r}, expected only {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
