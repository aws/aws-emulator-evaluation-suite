"""list-foundation-models-after-identity-policy-removed-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-foundation-models-after-identity-policy-removed-rejected"
GROUP = "overly-permissive"
SERVICES = ["bedrock", "iam"]

_ACTION = "bedrock:ListFoundationModels"
_POLICY_NAME = "catalog-read"
_SESSION = "catalog-reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 30.0))


def _session_client(ctx, role_arn: str):
    """Assume ``role_arn`` and return (bedrock client, session ARN), waiting out trust propagation."""
    sts = ctx.client("sts")
    end = _deadline(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > end:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    else:
        raise AssertionError("the new role could not be assumed within 10 attempts")
    creds = out["Credentials"]
    client = ctx.client(
        "bedrock",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    return client, out["AssumedRoleUser"]["Arn"]


def _listing_once_allowed(ctx, client) -> list:
    """The model summaries, once the session's allow statement has reached Bedrock."""
    end = _deadline(ctx, 120.0)
    pause = 1.0
    while True:
        try:
            return client.list_foundation_models()["modelSummaries"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _refusal_once_revoked(ctx, client) -> tuple:
    """The (code, message) ListFoundationModels answers once the removed policy stops applying."""
    end = _deadline(ctx, 180.0)
    pause = 1.0
    while True:
        try:
            client.list_foundation_models()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > end:
            raise AssertionError("ListFoundationModels was still allowed after its policy was deleted")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _model_ids(ctx, summaries: list) -> set:
    assert isinstance(summaries, list) and summaries, (
        f"modelSummaries should be a non-empty list, got {type(summaries).__name__} of "
        f"{len(summaries) if isinstance(summaries, list) else 'n/a'} entries"
    )
    ids = set()
    for s in summaries:
        model_id = s["modelId"]
        want = rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}::foundation-model/{re.escape(model_id)}"
        assert re.fullmatch(want, s["modelArn"]), (
            f"summary for {model_id!r} carries modelArn {s['modelArn']!r}, not this Region's "
            "foundation-model ARN for that id"
        )
        ids.add(model_id)
    return ids


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFoundationModels answers modelSummaries to a role whose inline policy allows it, is
    refused with AccessDeniedException once that policy is deleted, and answers again once it is
    put back, so Bedrock evaluates the caller's identity policy on every catalog read.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-permissions.html
    """
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-fmcat-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    allow = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _ACTION, "Resource": "*"}],
        }
    )
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=allow)
    ctx.on_cleanup(
        _teardown(
            lambda n=role_name: iam.delete_role_policy(RoleName=n, PolicyName=_POLICY_NAME),
            "NoSuchEntity",
        )
    )

    reader, session_arn = _session_client(ctx, role["Arn"])
    assert session_arn == (
        f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"
    ), "the assumed session ARN does not name the check's role and session"

    first = _model_ids(ctx, _listing_once_allowed(ctx, reader))

    iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME)
    code, message = _refusal_once_revoked(ctx, reader)
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: {_ACTION} because no "
        f"identity-based policy allows the {_ACTION} action",
    ), f"the session without its policy got {code!r}: {message!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY_NAME, PolicyDocument=allow)
    again = _model_ids(ctx, _listing_once_allowed(ctx, reader))
    assert again == first, (
        f"after the policy was restored the catalog read listed {len(again)} model ids, "
        f"{len(again - first)} not in the first read and {len(first - again)} missing from it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
