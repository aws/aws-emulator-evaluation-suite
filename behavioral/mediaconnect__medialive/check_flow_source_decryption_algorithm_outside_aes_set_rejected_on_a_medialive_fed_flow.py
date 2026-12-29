"""flow-source-decryption-algorithm-outside-aes-set-rejected-on-a-medialive-fed-flow."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-source-decryption-algorithm-outside-aes-set-rejected-on-a-medialive-fed-flow"
GROUP = "source-decryption"
SERVICES = ["mediaconnect", "medialive"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "medialive.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_MEDIACONNECT_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "mediaconnect.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_FLOW_ACCESS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "mediaconnect:ManagedDescribeFlow",
                "mediaconnect:ManagedAddOutput",
                "mediaconnect:ManagedRemoveOutput",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _input_state(ml, input_id: str) -> str:
    try:
        return ml.describe_input(InputId=input_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return "DELETED"
        raise


def _wait_input(ml, input_id: str, wanted: set, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = _input_state(ml, input_id)
        if state in wanted or time.monotonic() > deadline:
            return state
        time.sleep(2)


def _delete_input(ml, input_id: str) -> None:
    """Delete the input and wait until it reads DELETED, so its role outlives it."""
    if _input_state(ml, input_id) != "DELETED":
        try:
            ml.delete_input(InputId=input_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    state = _wait_input(ml, input_id, {"DELETED"}, 240.0)
    if state != "DELETED":
        raise AssertionError(f"input still {state!r} after 240 s of waiting for its delete")


def _managed_outputs(mc, flow_arn: str) -> dict:
    """The flow's outputs that carry a MediaLive input ARN, keyed by that ARN."""
    outputs = mc.describe_flow(FlowArn=flow_arn)["Flow"].get("Outputs", [])
    return {o["MediaLiveInputArn"]: o for o in outputs if o.get("MediaLiveInputArn")}


_ROLE_NOT_READY = {"BadRequestException", "ConflictException", "ForbiddenException"}


def _create_input_with_retry(ml, ctx, **kwargs) -> dict:
    """CreateInput, retried while a new role's rights are not yet visible to MediaLive."""
    delay = 2.0
    for attempt in range(8):
        try:
            return ml.create_input(**kwargs)["Input"]
        except ClientError as exc:
            # until IAM has propagated a new role to MediaLive, it reads as untrusted or as
            # lacking one of its flow rights, each under its own code
            if exc.response["Error"]["Code"] not in _ROLE_NOT_READY or attempt == 7:
                raise
            if (ctx.time_left() or 900.0) < 120:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _secret_reader(secret_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
                "Resource": secret_arn,
            }
        ],
    })


def _delete_flow(mc, flow_arn: str) -> None:
    """Delete the flow and wait until it reads NotFound, so its key and role outlive it."""
    try:
        mc.delete_flow(FlowArn=flow_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            mc.describe_flow(FlowArn=flow_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("flow still readable 180 s after its delete")


def _error(fn) -> tuple:
    """(Error.Code, Error.Message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _input_flows(ml, input_id: str) -> tuple:
    """The input's state and the flow ARNs it lists."""
    described = ml.describe_input(InputId=input_id)
    return described["State"], [f["FlowArn"] for f in described.get("MediaConnectFlows", [])]


def _source_decryption(mc, flow_arn: str) -> dict:
    return mc.describe_flow(FlowArn=flow_arn)["Flow"]["Source"].get("Decryption") or {}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a flow feeding a MediaLive input, the source decrypts only with aes128, aes192 or aes256:
    another algorithm is refused and the source keeps its key; neither the refused nor the accepted
    re-keys detach the MediaLive input or remove its output from the flow.

    Reference: https://docs.aws.amazon.com/mediaconnect/latest/api/v1-flows-flowarn-source-sourcearn.html
    Reference: https://docs.aws.amazon.com/medialive/latest/ug/setup-input-emx.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    mc = ctx.client("mediaconnect")
    ml = ctx.client("medialive")

    secret_name = ctx.unique_name("sim2real-xsvc-srckey-")
    secret_arn = sm.create_secret(
        Name=secret_name,
        SecretString=secrets.token_hex(32),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(
        rf"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:"
        rf"{re.escape(secret_name)}-[A-Za-z0-9]{{6}}",
        secret_arn,
    ), "the new secret's ARN is not a Secrets Manager secret ARN of this account naming it"

    key_role_name = ctx.unique_name("sim2real-xsvc-mckey-")
    key_role_arn = iam.create_role(
        RoleName=key_role_name,
        AssumeRolePolicyDocument=json.dumps(_MEDIACONNECT_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, key_role_name), "NoSuchEntity"))
    assert key_role_arn == f"arn:aws:iam::{ctx.account}:role/{key_role_name}", (
        "the key role's ARN is not the IAM role ARN of this account naming it"
    )
    iam.put_role_policy(
        RoleName=key_role_name, PolicyName="read-key", PolicyDocument=_secret_reader(secret_arn)
    )

    ml_role_name = ctx.unique_name("sim2real-xsvc-mlflow-")
    ml_role_arn = iam.create_role(
        RoleName=ml_role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, ml_role_name), "NoSuchEntity"))
    assert ml_role_arn == f"arn:aws:iam::{ctx.account}:role/{ml_role_name}", (
        "the MediaLive role's ARN is not the IAM role ARN of this account naming it"
    )
    iam.put_role_policy(
        RoleName=ml_role_name, PolicyName="flow-access", PolicyDocument=json.dumps(_FLOW_ACCESS)
    )

    def decryption(algorithm: str) -> dict:
        return {
            "Algorithm": algorithm,
            "KeyType": "static-key",
            "RoleArn": key_role_arn,
            "SecretArn": secret_arn,
        }

    flow_name = ctx.unique_name("sim2real-xsvc-encflow-")
    flow = mc.create_flow(
        Name=flow_name,
        Source={
            "Name": "contribution",
            "Protocol": "zixi-push",
            "WhitelistCidr": "203.0.113.0/24",
            "Decryption": decryption("aes128"),
        },
        FlowTags={"sim2real": CHECK},
    )["Flow"]
    flow_arn = flow["FlowArn"]
    ctx.on_cleanup(lambda: _delete_flow(mc, flow_arn))
    source_arn = flow["Source"]["SourceArn"]
    flow_id = re.fullmatch(
        rf"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:flow:(1-[A-Za-z0-9]+-[0-9a-f]+):"
        rf"{re.escape(flow_name)}",
        flow_arn,
    )
    assert flow_id, "the new flow's ARN is not a MediaConnect flow ARN of this account naming it"
    assert source_arn == (
        f"arn:aws:mediaconnect:{ctx.region}:{ctx.account}:source:{flow_id.group(1)}:contribution"
    ), "the flow source's ARN is not the source ARN built from the flow id and the source name"
    got = _source_decryption(mc, flow_arn).get("Algorithm")
    assert got == "aes128", f"the new flow source decrypts with {got!r}, expected 'aes128'"

    created = _create_input_with_retry(
        ml,
        ctx,
        Name=ctx.unique_name("sim2real-xsvc-mlin-"),
        Type="MEDIACONNECT",
        MediaConnectFlows=[{"FlowArn": flow_arn}],
        RoleArn=ml_role_arn,
        Tags={"sim2real": CHECK},
    )
    input_id, input_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda: _delete_input(ml, input_id))
    assert re.fullmatch(r"[0-9]+", input_id), "the new input's id is not numeric"
    assert input_arn == f"arn:aws:medialive:{ctx.region}:{ctx.account}:input:{input_id}", (
        "the new input's ARN is not the MediaLive input ARN built from its id"
    )
    state = _wait_input(ml, input_id, {"DETACHED"}, _cap(ctx, 180.0))
    assert state == "DETACHED", f"the new input settled at {state!r}, expected 'DETACHED'"
    deadline = time.monotonic() + _cap(ctx, 120.0)
    managed = _managed_outputs(mc, flow_arn)
    while input_arn not in managed and time.monotonic() < deadline:
        time.sleep(2)
        managed = _managed_outputs(mc, flow_arn)
    assert list(managed) == [input_arn], (
        f"the flow's MediaLive outputs name {len(managed)} input ARN(s), expected only the new input"
    )

    code, message = _error(lambda: mc.update_flow_source(
        FlowArn=flow_arn, SourceArn=source_arn, Decryption=decryption("aes512")
    ))
    assert code == "BadRequestException", f"algorithm 'aes512' was refused with {code!r}"
    assert message == "Validation failed:\nInvalid EncryptionAlgorithm", f"algorithm 'aes512' was refused with message {message!r}"

    got = _source_decryption(mc, flow_arn).get("Algorithm")
    assert got == "aes128", f"after the refused update the source decrypts with {got!r}"
    managed = _managed_outputs(mc, flow_arn)
    assert list(managed) == [input_arn], (
        f"after the refused update the flow lists {len(managed)} MediaLive output(s), expected 1"
    )
    state, flows = _input_flows(ml, input_id)
    assert state == "DETACHED", f"after the refused update the input reads {state!r}"
    assert flows == [flow_arn], "after the refused update the input no longer lists only its flow"

    for algorithm in ("aes192", "aes256"):
        mc.update_flow_source(
            FlowArn=flow_arn, SourceArn=source_arn, Decryption=decryption(algorithm)
        )
        deadline = time.monotonic() + _cap(ctx, 60.0)
        got = _source_decryption(mc, flow_arn).get("Algorithm")
        while got != algorithm and time.monotonic() < deadline:
            time.sleep(2)
            got = _source_decryption(mc, flow_arn).get("Algorithm")
        assert got == algorithm, f"after updating to {algorithm!r} the source decrypts with {got!r}"
    final = _source_decryption(mc, flow_arn)
    assert (final.get("KeyType"), final.get("SecretArn")) == ("static-key", secret_arn), (
        f"the source's key type reads {final.get('KeyType')!r} and its secret matches: "
        f"{final.get('SecretArn') == secret_arn}"
    )
    managed = _managed_outputs(mc, flow_arn)
    assert list(managed) == [input_arn], (
        f"after re-keying the source the flow lists {len(managed)} MediaLive output(s), expected 1"
    )
    state, flows = _input_flows(ml, input_id)
    assert state == "DETACHED", f"after re-keying the source the input reads {state!r}"
    assert flows == [flow_arn], "after re-keying the source the input no longer lists only its flow"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
