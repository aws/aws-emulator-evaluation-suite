"""resource-policy-update-replaces-document-and-hash."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-policy-update-replaces-document-and-hash"
GROUP = "relation"
SERVICES = ["ssm"]
POLICY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
POLICY_HASH = r"[0-9a-f]{32}"


def _form(value: str) -> str:
    """Describe a value by length and character classes, never by its content."""
    classes = [
        label
        for label, pattern in (("lower", "[a-z]"), ("upper", "[A-Z]"), ("digit", "[0-9]"))
        if re.search(pattern, value)
    ]
    other = sorted({c for c in value if not c.isalnum()})
    return f"length {len(value)}, {'+'.join(classes) or 'none'}, other {''.join(other)!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _once_settled(fn):
    """Call ``fn`` until the resource has no policy change in flight, at most 8 attempts."""
    delay = 1.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            in_flight = err["Code"] == "MalformedResourcePolicyDocumentException" and err.get(
                "Message", ""
            ).startswith("InflightPolicy:")
            if not in_flight or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _drop_policy(ssm, arn: str, policy_id: str) -> None:
    """Delete the policy under whatever hash it carries now."""
    for entry in ssm.get_resource_policies(ResourceArn=arn)["Policies"]:
        if entry["PolicyId"] == policy_id:
            _once_settled(
                lambda h=entry["PolicyHash"]: ssm.delete_resource_policy(
                    ResourceArn=arn, PolicyId=policy_id, PolicyHash=h
                )
            )


def _document(account: str, arn: str, sid: str, actions: list) -> dict:
    partition = arn.split(":")[1]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": sid,
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
                "Action": actions,
                "Resource": arn,
            }
        ],
    }


def _stored(ctx, ssm, arn: str, policy_id: str, want_hash: str) -> dict:
    """Poll GetResourcePolicies until the policy carries ``want_hash``; return its entry."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 30.0)))
    while True:
        entries = ssm.get_resource_policies(ResourceArn=arn)["Policies"]
        mine = [e for e in entries if e["PolicyId"] == policy_id]
        if mine and mine[0]["PolicyHash"] == want_hash:
            assert len(entries) == 1, f"the parameter carries {len(entries)} policies, expected 1"
            return mine[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetResourcePolicies never showed the policy at its current hash; "
                f"{len(mine)} entr(ies) with its id"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResourcePolicies returns the id, hash and document PutResourcePolicy set, and an update
    under that id and hash keeps the id, issues a new hash and replaces the stored document.
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-rpol-")
    ssm.put_parameter(
        Name=name, Value="shared-value", Type="String", Tier="Advanced",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:ssm:{ctx.region}:{ctx.account}:parameter/{name}", arn), (
        f"parameter ARN has unexpected shape (length {len(arn)})"
    )

    first = _document(ctx.account, arn, "ReadOnly", ["ssm:GetParameter"])
    put = ssm.put_resource_policy(ResourceArn=arn, Policy=json.dumps(first))
    policy_id, first_hash = put["PolicyId"], put["PolicyHash"]
    ctx.on_cleanup(_teardown(lambda: _drop_policy(ssm, arn, policy_id), "ParameterNotFound"))
    assert re.fullmatch(POLICY_ID, policy_id), (
        f"PutResourcePolicy returned a PolicyId of unexpected shape ({_form(policy_id)})"
    )
    assert re.fullmatch(POLICY_HASH, first_hash), (
        f"PutResourcePolicy returned a PolicyHash of unexpected shape ({_form(first_hash)})"
    )

    # A one-element Action list is stored as its single action string.
    first_stored = json.loads(json.dumps(first))
    first_stored["Statement"][0]["Action"] = "ssm:GetParameter"
    entry = _stored(ctx, ssm, arn, policy_id, first_hash)
    assert json.loads(entry["Policy"]) == first_stored, (
        f"stored document {entry['Policy']!r} differs from the one put"
    )

    second = _document(ctx.account, arn, "ReadAndList", ["ssm:GetParameter", "ssm:GetParameters"])
    updated = _once_settled(
        lambda: ssm.put_resource_policy(
            ResourceArn=arn, Policy=json.dumps(second), PolicyId=policy_id, PolicyHash=first_hash
        )
    )
    assert updated["PolicyId"] == policy_id, "an update under a PolicyId returned a different id"
    assert updated["PolicyHash"] != first_hash, "an update with a new document kept the old hash"
    assert re.fullmatch(POLICY_HASH, updated["PolicyHash"]), (
        f"the update returned a PolicyHash of unexpected shape ({_form(updated['PolicyHash'])})"
    )

    entry = _stored(ctx, ssm, arn, policy_id, updated["PolicyHash"])
    assert json.loads(entry["Policy"]) == second, (
        f"after the update the stored document is {entry['Policy']!r}, expected the second one"
    )

    _once_settled(
        lambda: ssm.delete_resource_policy(
            ResourceArn=arn, PolicyId=policy_id, PolicyHash=updated["PolicyHash"]
        )
    )
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 30.0)))
    while ssm.get_resource_policies(ResourceArn=arn)["Policies"]:
        assert time.monotonic() < deadline, "a deleted resource policy is still returned"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
