"""harness-endpoint-read-returns-each-member-create-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "harness-endpoint-read-returns-each-member-create-set"
GROUP = "representation"
SERVICES = ["bedrock-agentcore-control", "iam"]

_HARNESS_WAIT_S = 600
_ENDPOINT_WAIT_S = 300
_GONE_WAIT_S = 600
_MODEL_ID = "amazon.nova-lite-v1:0"


def _harness_role(ctx, iam) -> str:
    """A role the AgentCore service may assume, allowed only to invoke Bedrock models."""
    role_name = ctx.unique_name("sim2real-hepr-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
            "Resource": [
                "arn:aws:bedrock:*::foundation-model/*",
                f"arn:aws:bedrock:*:{ctx.account}:inference-profile/*",
            ],
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="invoke-models", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="invoke-models"), "NoSuchEntity"
    ))
    return arn


def _ignore_missing(undo, *gone_codes: str) -> None:
    """Run ``undo``; only the named not-found codes count as already undone."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone_codes:
            raise


def _settle(read, busy: tuple[str, ...], *, timeout_s: float):
    """Read until the status leaves ``busy``; raise when ``timeout_s`` passes first."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        item = read()
        if item["status"] not in busy:
            return item
        if time.monotonic() > deadline:
            raise AssertionError(f"status still {item['status']!r} after {timeout_s} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _until_gone(read, delete, *, what: str, timeout_s: float) -> None:
    """Delete once the resource is out of a transition, then read until ResourceNotFound."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    sent = False
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                delete()
                sent = True
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException":
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} {timeout_s} s into its teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _create_harness(bac, name: str, role_arn: str) -> dict:
    """CreateHarness, retried while a just-created role is not yet assumable."""
    # IAM exposes no propagation signal and the harness assumes its role after the create
    # returns, so give a new role a moment before the first use; the retry below stays the guard.
    # fixed-wait: IAM role propagation exposes no condition to poll
    time.sleep(10)
    pause = 2.0
    for attempt in range(8):
        try:
            return bac.create_harness(
                harnessName=name, executionRoleArn=role_arn,
                model={"bedrockModelConfig": {"modelId": _MODEL_ID}}, tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
        time.sleep(pause)
        pause *= 2
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetHarnessEndpoint returns the endpointName, description, harnessId and harnessName the
    create set; it does not echo the created targetVersion, so a READY endpoint's liveVersion
    stands in for it and must equal the version the endpoint was created for.
    """
    bac = ctx.client("bedrock-agentcore-control")
    role_arn = _harness_role(ctx, ctx.client("iam"))

    harness_name = ctx.unique_name("sim2real_hepr_").replace("-", "_")
    harness_id = _create_harness(bac, harness_name, role_arn)["harness"]["harnessId"]
    ctx.on_cleanup(lambda: _until_gone(
        lambda: bac.get_harness(harnessId=harness_id)["harness"],
        lambda: bac.delete_harness(harnessId=harness_id),
        what="harness", timeout_s=_GONE_WAIT_S,
    ))
    harness = _settle(lambda: bac.get_harness(harnessId=harness_id)["harness"], ("CREATING",),
                      timeout_s=_HARNESS_WAIT_S)
    assert harness["status"] == "READY", (
        f"harness settled in {harness['status']!r}, not READY: {harness.get('failureReason')!r}"
    )
    version = harness["harnessVersion"]

    endpoint_name = ctx.unique_name("sim2real_ep_").replace("-", "_")
    description = f"pinned to harness version {version}"
    bac.create_harness_endpoint(
        harnessId=harness_id,
        endpointName=endpoint_name,
        targetVersion=version,
        description=description,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _until_gone(
        lambda: bac.get_harness_endpoint(harnessId=harness_id, endpointName=endpoint_name)["endpoint"],
        lambda: bac.delete_harness_endpoint(harnessId=harness_id, endpointName=endpoint_name),
        what="harness endpoint", timeout_s=_ENDPOINT_WAIT_S,
    ))

    got = _settle(
        lambda: bac.get_harness_endpoint(harnessId=harness_id, endpointName=endpoint_name)["endpoint"],
        ("CREATING",), timeout_s=_ENDPOINT_WAIT_S,
    )
    assert got["status"] == "READY", f"endpoint settled in {got['status']!r}, not READY"
    assert got["endpointName"] == endpoint_name, (
        f"endpointName read back as {got['endpointName']!r}, created as {endpoint_name!r}"
    )
    assert got["harnessId"] == harness_id, "the endpoint reports a different harnessId than its parent"
    assert got["harnessName"] == harness_name, (
        f"harnessName read back as {got['harnessName']!r}, the parent is {harness_name!r}"
    )
    assert got.get("description") == description, (
        f"description read back as {got.get('description')!r}, created as {description!r}"
    )
    # The read reports the version a READY endpoint serves as liveVersion; targetVersion is not echoed.
    assert got.get("liveVersion") == version, (
        f"a READY endpoint pinned to {version!r} serves liveVersion {got.get('liveVersion')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
