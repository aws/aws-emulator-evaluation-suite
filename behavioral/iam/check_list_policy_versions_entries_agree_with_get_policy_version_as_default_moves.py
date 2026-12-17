"""list-policy-versions-entries-agree-with-get-policy-version-as-default-moves."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policy-versions-entries-agree-with-get-policy-version-as-default-moves"
GROUP = "list-get-agreement"
SERVICES = ["iam"]


def _doc(action: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Only", "Effect": "Allow", "Action": action, "Resource": "*"}],
    }


_DOCS = {"v1": _doc("sqs:ListQueues"), "v2": _doc("sns:ListTopics"), "v3": _doc("logs:DescribeLogGroups")}


def _remove_policy(iam, arn: str):
    """Delete every non-default version of ``arn``, then the policy; a policy already gone is fine."""

    def undo() -> None:
        try:
            for page in iam.get_paginator("list_policy_versions").paginate(PolicyArn=arn):
                for v in page["Versions"]:
                    if not v["IsDefaultVersion"]:
                        iam.delete_policy_version(PolicyArn=arn, VersionId=v["VersionId"])
            iam.delete_policy(PolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


def _versions(iam, arn: str) -> dict:
    """ListPolicyVersions for ``arn`` across all pages, keyed by VersionId."""
    out = {}
    for page in iam.get_paginator("list_policy_versions").paginate(PolicyArn=arn):
        for v in page["Versions"]:
            out[v["VersionId"]] = v
    return out


def _settle(iam, arn: str, ids: set, default: str, budget_s: float = 60.0) -> dict:
    """Poll the listing until it holds exactly ``ids`` with ``default`` as the one default."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = _versions(iam, arn)
        defaults = {k for k, v in listed.items() if v["IsDefaultVersion"]}
        if set(listed) == ids and defaults == {default}:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s ListPolicyVersions shows {sorted(listed)!r} with default "
                f"{sorted(defaults)!r}; expected {sorted(ids)!r} with default {default!r}"
            )
        time.sleep(1)


def _agree(iam, arn: str, listed: dict, stage: str) -> None:
    for vid, entry in listed.items():
        got = iam.get_policy_version(PolicyArn=arn, VersionId=vid)["PolicyVersion"]
        for field in ("VersionId", "IsDefaultVersion", "CreateDate"):
            assert entry[field] == got[field], (
                f"{stage}, {vid} {field}: ListPolicyVersions has {entry[field]!r}, "
                f"GetPolicyVersion has {got[field]!r}"
            )
        assert got["Document"] == _DOCS[vid], (
            f"{stage}, GetPolicyVersion {vid} Document {got['Document']!r}, expected {_DOCS[vid]!r}"
        )
        assert "Document" not in entry, (
            f"{stage}, ListPolicyVersions {vid} carried a Document {entry['Document']!r}; "
            "the listing returns no policy text"
        )


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListPolicyVersions entry matches GetPolicyVersion on VersionId, IsDefaultVersion and
    CreateDate as the default moves, and deleting v2 leaves v1 and v3 with unchanged identifiers.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pv-")
    arn = iam.create_policy(
        PolicyName=name, PolicyDocument=json.dumps(_DOCS["v1"]),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_remove_policy(iam, arn))

    second = iam.create_policy_version(
        PolicyArn=arn, PolicyDocument=json.dumps(_DOCS["v2"]), SetAsDefault=False
    )["PolicyVersion"]
    third = iam.create_policy_version(
        PolicyArn=arn, PolicyDocument=json.dumps(_DOCS["v3"]), SetAsDefault=True
    )["PolicyVersion"]
    assert (second["VersionId"], third["VersionId"]) == ("v2", "v3"), (
        f"new versions were numbered {second['VersionId']!r} and {third['VersionId']!r}"
    )

    listed = _settle(iam, arn, {"v1", "v2", "v3"}, "v3")
    _agree(iam, arn, listed, "default v3")

    iam.set_default_policy_version(PolicyArn=arn, VersionId="v1")
    listed = _settle(iam, arn, {"v1", "v2", "v3"}, "v1")
    _agree(iam, arn, listed, "default moved back to v1")
    policy = iam.get_policy(PolicyArn=arn)["Policy"]
    assert policy["DefaultVersionId"] == "v1", (
        f"GetPolicy DefaultVersionId {policy['DefaultVersionId']!r}, expected 'v1'"
    )

    iam.delete_policy_version(PolicyArn=arn, VersionId="v2")
    listed = _settle(iam, arn, {"v1", "v3"}, "v1")
    _agree(iam, arn, listed, "after deleting v2")

    try:
        answer = iam.get_policy_version(PolicyArn=arn, VersionId="v2")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"GetPolicyVersion of the deleted v2 succeeded: {answer!r}")
    want = ("NoSuchEntity", f"Policy {arn} version v2 does not exist or is not attachable.")
    assert got == want, f"GetPolicyVersion of the deleted v2 answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
