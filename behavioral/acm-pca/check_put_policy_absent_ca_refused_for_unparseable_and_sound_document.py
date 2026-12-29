"""put-policy-absent-ca-refused-for-unparseable-and-sound-document."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-policy-absent-ca-refused-for-unparseable-and-sound-document"
GROUP = "absent-ca"
SERVICES = ["acm-pca"]

_GONE = ("ResourceNotFoundException", "Could not find specified CA")


def _refused_with(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call on a CA nobody created fails."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a policy call on an absent CA was accepted: {sorted(resp)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutPolicy naming an absent CA is refused with ResourceNotFoundException whether its document
    is unparseable or well formed, and GetPolicy of that CA draws the same refusal; only the
    absent-CA refusal is graded, since a document refusal on its own needs a live CA.
    """
    pca = ctx.client("acm-pca")
    ca_arn = f"arn:aws:acm-pca:{ctx.region}:{ctx.account}:certificate-authority/{uuid.uuid4()}"
    sound = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnAccountDescribe",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "acm-pca:DescribeCertificateAuthority",
            "Resource": ca_arn,
        }],
    })

    both = _refused_with(lambda: pca.put_policy(ResourceArn=ca_arn, Policy='{"Version": "2012-10-17", "Statement": ['))
    assert both == _GONE, f"an unparseable policy on an absent CA drew {both!r}, expected {_GONE!r}"

    fixed = _refused_with(lambda: pca.put_policy(ResourceArn=ca_arn, Policy=sound))
    assert fixed == _GONE, f"a well-formed policy on the absent CA drew {fixed!r}, expected {_GONE!r}"

    read = _refused_with(lambda: pca.get_policy(ResourceArn=ca_arn))
    assert read == _GONE, f"GetPolicy of the absent CA drew {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
