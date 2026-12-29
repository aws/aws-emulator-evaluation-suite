"""context-keys-for-custom-policy-document-length-bounds."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'context-keys-for-custom-policy-document-length-bounds'
GROUP = 'policy-evaluation'
SERVICES = ['iam']

_MAX_DOCUMENT = 131072
_CONDITION_KEYS = {"aws:PrincipalTag/team", "s3:prefix"}


def _document_of_length(length: int) -> str:
    """A valid policy naming two condition keys, padded with spaces to exactly ``length``."""
    body = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": "arn:aws:s3:::amzn-s3-demo-bucket",
            "Condition": {
                "StringEquals": {"aws:PrincipalTag/team": "analytics"},
                "StringLike": {"s3:prefix": "reports/*"},
            },
        }],
    })
    pad = length - len(body)
    assert pad >= 0, f"base document is {len(body)} characters, longer than {length}"
    return body[:-1] + " " * pad + body[-1]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A 131072-character policy document is accepted; 131073 characters or empty is refused with
    ValidationError."""
    iam = ctx.client("iam")
    # The SDK refuses an empty member before sending it; this client lets the service decide.
    raw = ctx.client("iam", config=Config(parameter_validation=False))

    at_limit = _document_of_length(_MAX_DOCUMENT)
    assert len(at_limit) == _MAX_DOCUMENT, f"built {len(at_limit)} characters"
    keys = iam.get_context_keys_for_custom_policy(PolicyInputList=[at_limit])["ContextKeyNames"]
    assert set(keys) == _CONDITION_KEYS, (
        f"a {_MAX_DOCUMENT}-character document returned context keys {sorted(keys)!r}, "
        f"expected {sorted(_CONDITION_KEYS)!r}"
    )

    # A list member's refusal names every constraint on the member, not only the one it broke.
    want = (
        "ValidationError",
        "1 validation error detected: Value at 'policyInputList' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to "
        f"{_MAX_DOCUMENT}, Member must have length greater than or equal to 1, Member must "
        r"satisfy regular expression pattern: [\u0009\u000A\u000D\u0020-\u007E\u00A1-\u00FF]+]",
    )
    over = _document_of_length(_MAX_DOCUMENT + 1)
    got = _refusal(lambda: iam.get_context_keys_for_custom_policy(PolicyInputList=[over]))
    assert got == want, f"a {_MAX_DOCUMENT + 1}-character document gave {got[0]!r} {got[1][:600]!r}"

    got = _refusal(lambda: raw.get_context_keys_for_custom_policy(PolicyInputList=[""]))
    assert got == want, f"an empty document gave {got[0]!r} {got[1][:600]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
