"""telemetry-pipeline-reserved-aws-tag-prefix-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "telemetry-pipeline-reserved-aws-tag-prefix-rejected"
GROUP = "tagging"
SERVICES = ["observabilityadmin"]

_RESERVED = "Tags starting with 'aws:' are reserved for AWS use"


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


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _tag_set(oa, arn):
    return oa.list_tags_for_resource(ResourceARN=arn)["Tags"]


def _until_tag_set(oa, arn, settled, budget_s, what):
    """The listed tag set once ``settled(tags)`` holds; tag writes may take a moment to list."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_set(oa, arn)
        if settled(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: listed tags never settled, last read {seen!r}")
        time.sleep(2)


def _status(oa, arn):
    return oa.get_telemetry_pipeline(PipelineIdentifier=arn)["Pipeline"]["Status"]


def _until_not_transitional(oa, arn, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(oa, arn)
        if status not in ("CREATING", "UPDATING", "DELETING"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_pipeline(oa, arn, budget_s=240.0):
    """Delete the pipeline and return once a read answers ResourceNotFoundException."""
    try:
        _until_not_transitional(oa, arn, budget_s)
        oa.delete_telemetry_pipeline(PipelineIdentifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            _status(oa, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _remove_role(iam, role, policy):
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _logs_source_role(ctx, iam, role):
    """A role CloudWatch Logs may assume, allowed to process only log groups named after it."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _remove_role(iam, r, "pipeline-source"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        f"CreateRole returned {arn!r}, expected a role ARN for {role!r} in this account"
    )
    iam.put_role_policy(RoleName=role, PolicyName="pipeline-source", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:processWithPipeline"],
            "Resource": [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{role}*"],
        }],
    }))
    return arn


def _pipeline_body(role_arn, source_name):
    return (
        "pipeline:\n"
        "  source:\n"
        "    cloudwatch_logs:\n"
        "      log_event_metadata:\n"
        f'        data_source_name: "{source_name}"\n'
        '        data_source_type: "default"\n'
        "      aws:\n"
        f'        sts_role_arn: "{role_arn}"\n'
        "  processor:\n"
        "    - parse_json: {}\n"
        "  sink:\n"
        "    - cloudwatch_logs:\n"
        '        log_group: "@original"\n'
    )


def _create_pipeline(oa, name, body, budget_s):
    """CreateTelemetryPipeline, retried while a just-created source role is still propagating."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    for _ in range(8):
        try:
            return oa.create_telemetry_pipeline(
                Name=name, Configuration={"Body": body}, Tags={"sim2real": CHECK}
            )["Arn"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and "role" in err["Message"].lower()
            if not propagating or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("CreateTelemetryPipeline kept refusing the new source role")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """TagResource refuses a key under the reserved aws: prefix with ValidationException and adds
    nothing, while the same tag under a plain key is accepted; untagging every key the caller
    added restores exactly the tag set the pipeline listed before.
    """
    oa = ctx.client("observabilityadmin")
    iam = ctx.client("iam")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(240.0, left / 4))

    name = ctx.unique_name("sim2real-").lower()
    role_arn = _logs_source_role(ctx, iam, name)
    arn = _create_pipeline(oa, name, _pipeline_body(role_arn, name.replace("-", "_")), wait_s)
    ctx.on_cleanup(lambda a=arn: _remove_pipeline(oa, a))
    arn_form = (rf"arn:aws:observabilityadmin:{re.escape(ctx.region)}:{ctx.account}"
                r":telemetry-pipeline/[a-z0-9]+")
    assert re.fullmatch(arn_form, arn), f"CreateTelemetryPipeline returned {arn!r}"
    status = _until_not_transitional(oa, arn, wait_s)
    assert status == "ACTIVE", f"pipeline settled at {status!r}, expected 'ACTIVE'"

    before = _until_tag_set(oa, arn, lambda t: t.get("sim2real") == CHECK, wait_s,
                            "the tag passed at create")
    added = {"team": "observability", "stage": "test"}
    assert not set(added) & set(before), f"keys to add already listed: {sorted(before)!r}"

    oa.tag_resource(ResourceARN=arn, Tags=added)
    with_added = {**before, **added}
    _until_tag_set(oa, arn, lambda t: t == with_added, wait_s, "after tagging two plain keys")

    got = _refusal(lambda: oa.tag_resource(ResourceARN=arn, Tags={"aws:owner": "platform"}))
    assert got == ("ValidationException", _RESERVED), (
        f"tagging the key 'aws:owner' gave {got!r}, expected ('ValidationException', {_RESERVED!r})"
    )
    after_refusal = _tag_set(oa, arn)
    assert after_refusal == with_added, (
        f"the refused tag changed the listed set: {after_refusal!r}, expected {with_added!r}"
    )

    oa.tag_resource(ResourceARN=arn, Tags={"owner": "platform"})
    with_owner = {**with_added, "owner": "platform"}
    settled = _until_tag_set(oa, arn, lambda t: t == with_owner, wait_s,
                             "after tagging the key 'owner'")
    assert "aws:owner" not in settled, (
        f"the refused key 'aws:owner' listed once a later write settled: {settled!r}"
    )

    oa.untag_resource(ResourceARN=arn, TagKeys=[*added, "owner"])
    restored = _until_tag_set(oa, arn, lambda t: t == before, wait_s,
                              "after untagging every key the caller added")
    assert restored == before, f"untagging left {restored!r}, expected the prior set {before!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
