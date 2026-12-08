"""update-template-unknown-template-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-template-unknown-template-rejected"
GROUP = "not-found"
SERVICES = ["pca-connector-ad"]

_CALLER = re.compile(r"^arn:(aws[a-z-]*):(?:iam|sts)::(\d{12}):.+$")

# A complete V2 definition for a computer certificate valid one year, renewed six weeks early.
_DEFINITION = {
    "TemplateV2": {
        "CertificateValidity": {
            "ValidityPeriod": {"Period": 1, "PeriodType": "YEARS"},
            "RenewalPeriod": {"Period": 6, "PeriodType": "WEEKS"},
        },
        "PrivateKeyAttributes": {"KeySpec": "SIGNATURE", "MinimalKeyLength": 2048},
        "PrivateKeyFlags": {"ClientVersion": "WINDOWS_SERVER_2012", "ExportableKey": False},
        "EnrollmentFlags": {"IncludeSymmetricAlgorithms": False, "UserInteractionRequired": False},
        "SubjectNameFlags": {"RequireCommonName": True, "SanRequireDns": True},
        "GeneralFlags": {"AutoEnrollment": True, "MachineType": True},
        "Extensions": {
            "KeyUsage": {"Critical": True, "UsageFlags": {"DigitalSignature": True}},
            "ApplicationPolicies": {"Policies": [{"PolicyType": "CLIENT_AUTHENTICATION"}]},
        },
    }
}


def _refusal(call):
    """(code, message, ResourceId, ResourceType) of the error ``call`` raises; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        body = exc.response
        return (body["Error"].get("Code"), body["Error"].get("Message"),
                body.get("ResourceId"), body.get("ResourceType"))
    raise AssertionError(f"call naming an unknown template was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateTemplate on a well-formed template ARN that does not exist is refused 404 naming the
    template, creates nothing a later GetTemplate finds, and ListConnectors still succeeds.

    Reference: https://docs.aws.amazon.com/pca-connector-ad/latest/APIReference/API_UpdateTemplate.html
    """
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    shape = _CALLER.match(caller)
    assert shape, f"caller ARN does not have the IAM/STS ARN shape: {caller!r}"
    partition, account = shape.group(1), shape.group(2)
    pcad = ctx.client("pca-connector-ad")

    connector = f"arn:{partition}:pca-connector-ad:{ctx.region}:{account}:connector/{uuid.uuid4()}"
    template = f"{connector}/template/{uuid.uuid4()}"

    control = pcad.list_connectors(MaxResults=1)
    assert isinstance(control.get("Connectors"), list), f"ListConnectors answered {control!r}"

    got = _refusal(lambda: pcad.update_template(
        TemplateArn=template, Definition=_DEFINITION, ReenrollAllCertificateHolders=False))
    want = ("ResourceNotFoundException", f"Template was not found: {template}.", template, "Template")
    assert got == want, f"UpdateTemplate on an unknown template answered {got!r}, expected {want!r}"

    after = _refusal(lambda: pcad.get_template(TemplateArn=template))
    assert after == want, f"GetTemplate after the refused update answered {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
