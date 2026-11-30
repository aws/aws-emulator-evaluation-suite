"""not-principal-in-a-role-trust-policy."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "not-principal-in-a-role-trust-policy"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2

# CreateRole's answer for each trust policy: "OK" or (code, message).
_EXPECTED_CREATE = {
    "allow-not-principal": ("MalformedPolicyDocument", "Allow with NotPrincipal is not allowed."),
    "deny-not-principal": ("MalformedPolicyDocument", "AssumeRole policy must not contain NotPrincipal field."),
}


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateRole refuses a trust policy with NotPrincipal as MalformedPolicyDocument, worded one way
    with Allow and another with Deny, so no role trusts by NotPrincipal, while the role it names is
    created with a plain trust.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html
    """
    account = ctx.account
    iam = ctx.client("iam")
    root = f"arn:aws:iam::{account}:root"
    # The role the NotPrincipal names, created with a plain trust: CreateRole itself works.
    named_arn = _create_role(
        ctx,
        iam,
        ctx.unique_name("sim2real-behav-trustnp-named-"),
        _trust({"Effect": "Allow", "Principal": {"AWS": root}}),
    )
    trusts = {
        "allow-not-principal": _trust({"Effect": "Allow", "NotPrincipal": {"AWS": named_arn}}),
        "deny-not-principal": _trust(
            {"Effect": "Allow", "Principal": {"AWS": root}},
            {"Effect": "Deny", "NotPrincipal": {"AWS": named_arn}},
        ),
    }
    observed: dict = {}
    for label, doc in trusts.items():
        name = ctx.unique_name(f"sim2real-behav-trustnp-{label[:5]}-")
        try:
            _create_role(ctx, iam, name, doc)
            observed[label] = "OK"
        except ClientError as exc:
            err = exc.response.get("Error", {})
            observed[label] = (err.get("Code"), _plain(err.get("Message")))
    assert observed == _EXPECTED_CREATE, (
        f"trust policies with NotPrincipal: expected {_EXPECTED_CREATE!r}, observed {observed!r}"
    )


def _trust(*statements: dict) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [dict(s, Action="sts:AssumeRole") for s in statements],
    }


def _paced(call):
    """A mutating call, spaced from the previous one."""
    time.sleep(_PACE_S)
    return call()


def _create_role(ctx, iam, name: str, trust: dict) -> str:
    arn = _paced(
        lambda: iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda: _paced(lambda: iam.delete_role(RoleName=name)), "NoSuchEntity")
    )
    return arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
