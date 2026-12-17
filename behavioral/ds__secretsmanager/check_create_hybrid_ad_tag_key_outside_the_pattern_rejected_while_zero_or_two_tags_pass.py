"""create-hybrid-ad-tag-key-outside-the-pattern-rejected-while-zero-or-two-tags-pass."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-tag-key-outside-the-pattern-rejected-while-zero-or-two-tags-pass"
GROUP = "hybrid-directory-tags"
SERVICES = ["ds", "secretsmanager"]

# Well-formed but never issued, so every accepted request stops at the assessment lookup.
_UNISSUED_ASSESSMENT = "da-5e1f0a93c7b24d6e81"
_TAG_PATTERN = r"^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$"
_REQUEST_ID_TAIL = re.compile(r" : RequestId: [0-9a-f-]{36}$")


def _drop_secret(sm, arn):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _refusal(ds, arn, tag_list):
    """(code, message without its request id) of CreateHybridAD; a created directory raises."""
    kwargs = {"SecretArn": arn, "AssessmentId": _UNISSUED_ASSESSMENT}
    if tag_list is not None:
        kwargs["Tags"] = tag_list
    try:
        made = ds.create_hybrid_ad(**kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _REQUEST_ID_TAIL.sub("", err.get("Message", ""))
    if made.get("DirectoryId"):
        ds.delete_directory(DirectoryId=made["DirectoryId"])
    raise AssertionError(f"CreateHybridAD built a directory from an unissued assessment: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHybridAD takes no tags or a list of two alike, reaching the assessment lookup; a key
    with '#' is refused by its pattern first, and the referenced secret keeps only its own tags.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("hybtag-")
    own_tags = [{"Key": "check", "Value": name}]

    arn = sm.create_secret(
        Name=name,
        SecretString=json.dumps({
            "customerAdAdminDomainUsername": "domainjoin",
            "customerAdAdminDomainPassword": "Sample-Passw0rd-48!",
        }),
        Tags=own_tags,
    )["ARN"]
    ctx.on_cleanup(_drop_secret(sm, arn))

    lookup_miss = ("EntityDoesNotExistException",
                   f"Assessment Id {_UNISSUED_ASSESSMENT} does not exist.")
    untagged = _refusal(ds, arn, None)
    assert untagged == lookup_miss, f"without Tags CreateHybridAD answered {untagged!r}"

    pair = [{"Key": "cost-center", "Value": "ops"}, {"Key": "team-1", "Value": ""}]
    tagged = _refusal(ds, arn, pair)
    assert tagged == lookup_miss, f"with two well-formed tags CreateHybridAD answered {tagged!r}"

    bad = [{"Key": "cost-center", "Value": "ops"}, {"Key": "team#1", "Value": ""}]
    refused = _refusal(ds, arn, bad)
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value 'team#1' at 'tags.2.member.key' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_TAG_PATTERN}",
    ), f"a tag key holding '#' gave {refused!r}"

    described = sm.describe_secret(SecretId=arn)
    assert described.get("Tags") == own_tags, (
        f"the secret's tags became {described.get('Tags')!r}; only {own_tags!r} were set on it"
    )
    assert "DeletedDate" not in described, "the secret was scheduled for deletion by a refusal"

    again = _refusal(ds, arn, pair)
    assert again == lookup_miss, f"the two-tag request repeated after the refusal gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
