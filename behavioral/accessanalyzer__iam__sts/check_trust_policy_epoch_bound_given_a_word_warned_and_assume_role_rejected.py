"""trust-policy-epoch-bound-given-a-word-warned-and-assume-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trust-policy-epoch-bound-given-a-word-warned-and-assume-role-rejected"
GROUP = "overly_permissive"
SERVICES = ["accessanalyzer", "iam", "sts"]

# Codes a freshly created role or freshly minted session answers while IAM settles.
_UNSETTLED = {"AccessDenied", "InvalidClientTokenId"}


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


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, yet it returned {sorted(got)!r}")


def _denial(call) -> tuple[str, str]:
    """``(code, message)`` of a refusal, the message cut before the authorization-details pointer.

    The pointer names a per-request id, so only its form is checked: the id twice, the same.
    """
    code, message = _refused(call)
    head, _, pointer = message.partition(". Go to ")
    if pointer:
        auth_id = pointer.rsplit(" ", 1)[-1]
        assert auth_id.isalnum() and pointer.endswith(
            f"/authorization-details/{auth_id} for complete details, or call the "
            f"GetRequestAuthorizationDetails API with the following authorization id: {auth_id}"
        ), f"the denial's authorization-details pointer has an unexpected form: {pointer!r}"
    return code, head


def _after_iam_settles(call, label: str):
    """``call()`` retried with backoff, at most ten times, while new IAM state propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _UNSETTLED or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{label} did not succeed within ten attempts")


def _trust(account: str, bound: str) -> dict:
    """Trust the account for requests made while aws:EpochTime is below ``bound``."""
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Condition": {"NumericLessThan": {"aws:EpochTime": bound}}}]}


def _trust_findings(aa, document: dict) -> list[tuple[str, str, str]]:
    """Every ValidatePolicy finding for a role trust policy, as (type, issue code, details)."""
    out = []
    pages = aa.get_paginator("validate_policy").paginate(
        policyType="RESOURCE_POLICY", policyDocument=json.dumps(document),
        validatePolicyResourceType="AWS::IAM::AssumeRolePolicyDocument")
    for page in pages:
        out += [(f["findingType"], f["issueCode"], f["findingDetails"]) for f in page["findings"]]
    return out


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trust policy bounding aws:EpochTime by a word draws TYPE_MISMATCH_NUMBER; IAM stores it,
    and STS then refuses AssumeRole (AccessDenied) for the same request that a role bounded by
    a numeric epoch far ahead accepts.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    aa = ctx.client("accessanalyzer")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = sts.get_caller_identity()["Arn"]

    # 4102444800 is 2100-01-01T00:00:00Z in seconds since the epoch.
    numeric = _trust(ctx.account, "4102444800")
    worded = _trust(ctx.account, "next-century")

    warned = _trust_findings(aa, worded)
    assert warned == [(
        "WARNING", "TYPE_MISMATCH_NUMBER",
        "Add a valid numeric value for the condition operator NumericLessThan.",
    )], f"a numeric bound given a word should draw only the number type warning; got {warned!r}"
    clean = _trust_findings(aa, numeric)
    assert clean == [], f"the same trust policy with a numeric bound should be clean; got {clean!r}"

    def role_trusting(prefix: str, document: dict) -> tuple[str, str]:
        name = ctx.unique_name(prefix)[:64]
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(document),
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
        return name, arn

    def assume(arn: str):
        return sts.assume_role(RoleArn=arn, RoleSessionName="epoch-bounded", DurationSeconds=900)

    # The worded role is created first: once the later numeric role answers, the worded one
    # has had at least as long to propagate, so its refusal comes from its trust policy.
    bad_name, bad_arn = role_trusting("sim2real-xsvc-epochword-", worded)
    good_name, good_arn = role_trusting("sim2real-xsvc-epochnum-", numeric)

    kept = iam.get_role(RoleName=bad_name)["Role"]["AssumeRolePolicyDocument"]
    bound = kept["Statement"][0]["Condition"]["NumericLessThan"]["aws:EpochTime"]
    assert bound == "next-century", f"IAM should store the worded bound as written; stored {bound!r}"

    session = _after_iam_settles(lambda: assume(good_arn), "AssumeRole under a numeric bound")
    assumed = session["AssumedRoleUser"]["Arn"]
    assert assumed == f"arn:aws:sts::{ctx.account}:assumed-role/{good_name}/epoch-bounded", (
        f"the numerically bounded role should grant the session; got one ending "
        f"{assumed.rsplit('/', 1)[-1]!r}")

    denied = _denial(lambda: assume(bad_arn))
    assert denied == (
        "AccessDenied",
        f"User: {caller} is not authorized to perform: sts:AssumeRole on resource: {bad_arn}",
    ), f"a trust bound that is a word should admit no session; got {denied!r}"

    again = assume(good_arn)["AssumedRoleUser"]["Arn"]
    assert again == assumed, (
        f"the numeric role should still grant the session after the refusal; got one ending "
        f"{again.rsplit('/', 1)[-1]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
