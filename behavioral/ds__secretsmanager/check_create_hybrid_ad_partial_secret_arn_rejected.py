"""create-hybrid-ad-partial-secret-arn-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-partial-secret-arn-rejected"
GROUP = "hybrid-directory-secret"
SERVICES = ["ds", "secretsmanager"]

_ABSENT_ASSESSMENT = "da-71d0e8b3a64c2f9e05"
_ARN_PATTERN = r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$"
_RID_SUFFIX = re.compile(r" : RequestId: [0-9a-f-]{36}$")


def _purge(sm, arn):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _refusal_of(ds, secret_arn):
    """The (code, message) CreateHybridAD refused with, minus any request id; raises on success."""
    try:
        got = ds.create_hybrid_ad(SecretArn=secret_arn, AssessmentId=_ABSENT_ASSESSMENT)
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], _RID_SUFFIX.sub("", e.get("Message", ""))
    if got.get("DirectoryId"):
        ds.delete_directory(DirectoryId=got["DirectoryId"])
    raise AssertionError(f"CreateHybridAD was not refused: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A partial secret ARN that Secrets Manager itself resolves is refused by CreateHybridAD,
    whose SecretArn must be the full ARN ending in the six-character suffix.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/troubleshoot.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("sim2real-xsvc-hybarn-")
    full = sm.create_secret(
        Name=name,
        SecretString=json.dumps({"customerAdAdminDomainUsername": "joinacct",
                                 "customerAdAdminDomainPassword": "Sample-Only-Secret-8%"}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_purge(sm, full))

    assert re.fullmatch(_ARN_PATTERN, full), "the full secret ARN does not have the documented form"
    partial = full[: -len("-XXXXXX")]
    assert partial.endswith(f":secret:{name}"), "the partial ARN does not end at the secret name"
    assert not re.fullmatch(_ARN_PATTERN, partial), "the partial ARN unexpectedly fits the full form"

    resolved = sm.describe_secret(SecretId=partial)
    assert resolved["ARN"] == full, "Secrets Manager resolved the partial ARN to a different secret"

    code, message = _refusal_of(ds, partial)
    assert code == "ValidationException", f"the partial ARN gave code {code!r}: {message!r}"
    assert message.startswith("1 validation error detected: Value '") and message.endswith(
        "' at 'secretArn' failed to satisfy constraint: Member must satisfy regular expression"
        " pattern: " + _ARN_PATTERN
    ), f"the partial ARN gave message {message!r}"

    code, message = _refusal_of(ds, full)
    assert (code, message) == (
        "EntityDoesNotExistException",
        f"Assessment Id {_ABSENT_ASSESSMENT} does not exist.",
    ), f"the full ARN of the same secret gave {(code, message)!r}, not the assessment lookup"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
