"""list-resource-policies-one-per-page-walk-equals-the-unpaged-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resource-policies-one-per-page-walk-equals-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["secretsmanager"]


def _remove(sm, arn):
    """ForceDelete the secret; only its own not-found code counts as already removed."""

    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _page(sm, arn, page_size):
    """``(names, token_issued)`` of the first ListResourcePolicies page at ``page_size``."""
    resp = sm.list_resource_policies(SecretId=arn, MaxResults=page_size)
    return [p["PolicyName"] for p in resp["ResourcePolicies"]], "NextToken" in resp


def _unpaged(sm, arn):
    resp = sm.list_resource_policies(SecretId=arn)
    assert "NextToken" not in resp, "an unpaged list of one secret's policies carried a NextToken"
    return [p["PolicyName"] for p in resp["ResourcePolicies"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A secret holds at most its one default policy, so ListResourcePolicies at MaxResults=1 and
    at 100 answers the whole unpaged list on a single page with no NextToken, empty or not.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListResourcePolicies.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smrp-pages-")
    arn = sm.create_secret(
        Name=name, SecretString="paged-policy-listing",
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_remove(sm, arn))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
        rf"{re.escape(name)}-[A-Za-z0-9]{{6}}",
        arn,
    ), ("CreateSecret answered an ARN not shaped "
        "arn:<partition>:secretsmanager:<region>:<account>:secret:<name>-<6 alphanumerics>")

    bare = _page(sm, arn, 1)
    assert bare == ([], False), (
        f"a secret with no policy answered (names, NextToken issued) {bare!r} at MaxResults=1, "
        "expected an empty page with no NextToken"
    )
    assert _unpaged(sm, arn) == [], "the unpaged list of a secret with no policy is not empty"

    sm.put_resource_policy(SecretId=arn, ResourcePolicy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{arn.split(':')[1]}:iam::{ctx.account}:root"},
            "Action": "secretsmanager:GetResourcePolicy",
            "Resource": "*",
        }],
    }))

    deadline = time.monotonic() + 60
    while True:
        whole = _unpaged(sm, arn)
        if whole == ["default"]:
            break
        assert time.monotonic() < deadline, f"the unpaged list settled on {whole!r}, not ['default']"
        time.sleep(2)

    for size in (1, 100):
        got = _page(sm, arn, size)
        assert got == (["default"], False), (
            f"at MaxResults={size} the page answered (names, NextToken issued) {got!r}, "
            "expected (['default'], False)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
