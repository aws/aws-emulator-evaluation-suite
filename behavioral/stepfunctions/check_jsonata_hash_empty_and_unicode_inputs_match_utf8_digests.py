"""jsonata-hash-empty-and-unicode-inputs-match-utf8-digests."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jsonata-hash-empty-and-unicode-inputs-match-utf8-digests"
GROUP = "jsonata"
SERVICES = ["stepfunctions"]

_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
# The algorithm names $hash accepts, with the hashlib name that computes the same digest.
_ALGOS = {"MD5": "md5", "SHA-1": "sha1", "SHA-256": "sha256", "SHA-384": "sha384",
          "SHA-512": "sha512"}
_STOPPED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED")


def _teardown(undo, *not_found):
    """Run ``undo()``, treating only the given not-found codes as success."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_machine(ctx, definition):
    """A role for Step Functions to assume and a STANDARD machine using it."""
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    role = ctx.unique_name("sim2real-hashedge-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    tries = 0
    while True:
        tries += 1
        try:
            arn = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-hashedge-"), definition=json.dumps(definition),
                roleArn=role_arn, type="STANDARD", tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Until IAM propagates the trust policy the service cannot assume the role.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or tries >= 10:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda a=arn: sfn.delete_state_machine(stateMachineArn=a),
                             "StateMachineDoesNotExist"))
    return arn


def _stop_live(sfn, exec_arn):
    if sfn.describe_execution(executionArn=exec_arn)["status"] == "RUNNING":
        sfn.stop_execution(executionArn=exec_arn)


def _await(ctx, machine_arn, payload):
    """StartExecution and poll DescribeExecution to a terminal status."""
    sfn = ctx.client("stepfunctions")
    exec_arn = sfn.start_execution(
        stateMachineArn=machine_arn, name=ctx.unique_name("h-"), input=json.dumps(payload)
    )["executionArn"]
    ctx.on_cleanup(_teardown(lambda e=exec_arn: _stop_live(sfn, e), "ExecutionDoesNotExist"))
    left = ctx.time_left()
    budget_s = 120.0 if left is None else max(10.0, min(120.0, left - 30))
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] in _STOPPED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {desc['status']!r} after {budget_s:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """$hash returns the lowercase hex digest of the UTF-8 bytes for every documented algorithm on
    an empty string, one character, and multi-byte text including an astral-plane emoji.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/transforming-data.html
    """
    texts = {"empty": "", "single": "a", "accented": "Ünïcödé", "cjk_emoji": "日本 🚀 ✓"}
    output = {
        f"{label}_{alg}": f"{{% $hash($states.input.{label}, '{alg}') %}}"
        for label in texts for alg in _ALGOS
    }
    definition = {
        "QueryLanguage": "JSONata",
        "StartAt": "Digest",
        "States": {"Digest": {"Type": "Pass", "Output": output, "End": True}},
    }
    desc = _await(ctx, _new_machine(ctx, definition), texts)
    assert desc["status"] == "SUCCEEDED", (
        f"the execution ended {desc['status']!r}: error={desc.get('error')!r} "
        f"cause={desc.get('cause')!r}"
    )
    got = json.loads(desc["output"])
    for label, text in texts.items():
        for alg, py_name in _ALGOS.items():
            want = hashlib.new(py_name, text.encode("utf-8")).hexdigest()
            key = f"{label}_{alg}"
            assert got.get(key) == want, (
                f"$hash({text!r}, {alg!r}) gave {got.get(key)!r}; the UTF-8 digest is {want!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
