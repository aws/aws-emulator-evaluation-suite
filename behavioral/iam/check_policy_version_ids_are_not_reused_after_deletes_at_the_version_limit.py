"""policy-version-ids-are-not-reused-after-deletes-at-the-version-limit."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-version-ids-are-not-reused-after-deletes-at-the-version-limit"
GROUP = "versioning"
SERVICES = ["iam"]


def _doc(marker: str) -> str:
    """A document told apart from its siblings by its Sid; the policy is attached to nothing."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": marker,
        "Effect": "Allow",
        "Action": "iam:ListUserTags",
        "Resource": "*",
    }]})


def _refused_with(fn):
    """(code, message) of the refusal ``fn`` meets; an accepted call raises."""
    try:
        returned = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {returned!r}")


def _version_ids(iam, arn: str) -> set:
    pages = iam.get_paginator("list_policy_versions").paginate(PolicyArn=arn)
    return {v["VersionId"] for page in pages for v in page["Versions"]}


def _purge(iam, arn: str):
    """Cleanup: delete every non-default version, then the policy; only NoSuchEntity means gone."""

    def _go() -> None:
        try:
            pages = iam.get_paginator("list_policy_versions").paginate(PolicyArn=arn)
            for v in [v for page in pages for v in page["Versions"]]:
                if not v["IsDefaultVersion"]:
                    iam.delete_policy_version(PolicyArn=arn, VersionId=v["VersionId"])
            iam.delete_policy(PolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return _go


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """At the five-version limit DeletePolicyVersion succeeds and frees one slot, and a new version
    takes the next number rather than a freed one, so deleting v2 and v4 leaves v1, v3, v5, v6, v7.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-pvid-")
    arn = iam.create_policy(
        PolicyName=name, PolicyDocument=_doc("first"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_purge(iam, arn))

    for n in range(2, 6):
        made = iam.create_policy_version(PolicyArn=arn, PolicyDocument=_doc(f"n{n}"))["PolicyVersion"]
        assert made["VersionId"] == f"v{n}", f"version {n} was numbered {made['VersionId']!r}"
    assert _version_ids(iam, arn) == {"v1", "v2", "v3", "v4", "v5"}, (
        f"the full policy lists {sorted(_version_ids(iam, arn))!r}"
    )

    iam.delete_policy_version(PolicyArn=arn, VersionId="v2")
    sixth = iam.create_policy_version(PolicyArn=arn, PolicyDocument=_doc("n6"))["PolicyVersion"]
    assert sixth["VersionId"] == "v6", f"the version after deleting v2 was {sixth['VersionId']!r}"

    iam.delete_policy_version(PolicyArn=arn, VersionId="v4")
    seventh = iam.create_policy_version(
        PolicyArn=arn, PolicyDocument=_doc("n7"), SetAsDefault=True
    )["PolicyVersion"]
    assert (seventh["VersionId"], seventh["IsDefaultVersion"]) == ("v7", True), (
        f"the version after deleting v4 was {seventh!r}"
    )

    listed = _version_ids(iam, arn)
    assert listed == {"v1", "v3", "v5", "v6", "v7"}, f"the policy now lists {sorted(listed)!r}"
    policy = iam.get_policy(PolicyArn=arn)["Policy"]
    assert policy["DefaultVersionId"] == "v7", f"GetPolicy default is {policy['DefaultVersionId']!r}"

    body = iam.get_policy_version(PolicyArn=arn, VersionId="v6")["PolicyVersion"]["Document"]
    sid = (json.loads(body) if isinstance(body, str) else body)["Statement"][0]["Sid"]
    assert sid == "n6", f"v6 holds the document marked {sid!r}, expected the sixth write"

    for gone in ("v2", "v4"):
        got = _refused_with(lambda g=gone: iam.get_policy_version(PolicyArn=arn, VersionId=g))
        assert got == ("NoSuchEntity", f"Policy {arn} version {gone} does not exist or is not attachable."), (
            f"GetPolicyVersion on deleted {gone} gave {got!r}"
        )

    got = _refused_with(lambda: iam.create_policy_version(PolicyArn=arn, PolicyDocument=_doc("n8")))
    assert got == ("LimitExceeded", (
        "A managed policy can have up to 5 versions. Before you create a new version, you must "
        "delete an existing version."
    )), f"a sixth concurrent version gave {got!r}"
    assert _version_ids(iam, arn) == listed, "the refused create changed the version list"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
