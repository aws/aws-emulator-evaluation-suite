"""export-of-aws-official-lens-rejected."""
from __future__ import annotations

import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-of-aws-official-lens-rejected"
GROUP = "custom-lens-export"
SERVICES = ["wellarchitected"]


def _lens_document(name: str) -> str:
    """A minimal custom lens with one pillar, one question and its fallback choice."""
    return json.dumps({
        "schemaVersion": "2021-11-01",
        "name": name,
        "description": "Backup coverage questions.",
        "pillars": [{
            "id": "backup_cover",
            "name": "Backup coverage",
            "questions": [{
                "id": "backup_tested",
                "title": "Are restores tested?",
                "description": "Backups are restored on a schedule to prove they work.",
                "choices": [
                    {"id": "restore_yes", "title": "Yes",
                     "helpfulResource": {"displayText": "Restores are rehearsed."},
                     "improvementPlan": {"displayText": "Schedule a restore drill."}},
                    {"id": "restore_no", "title": "None of these",
                     "helpfulResource": {"displayText": "Restores are never rehearsed."}},
                ],
                "riskRules": [
                    {"condition": "restore_yes", "risk": "NO_RISK"},
                    {"condition": "default", "risk": "HIGH_RISK"},
                ],
            }],
        }],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {str(result)[:200]!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ExportLens refuses an AWS official lens, by alias and by ARN, while the caller's own custom
    lens exports; the official lens stays readable through GetLens.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_ExportLens.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-noexport-")

    lens_arn = wa.import_lens(
        JSONString=_lens_document(name),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["LensArn"]
    ctx.on_cleanup(_teardown(
        lambda arn=lens_arn: wa.delete_lens(
            LensAlias=arn, LensStatus="ALL", ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))

    own = json.loads(wa.export_lens(LensAlias=lens_arn)["LensJSON"])
    assert own["name"] == name, f"the caller's own lens exported as {own.get('name')!r}"

    official = wa.get_lens(LensAlias="wellarchitected")["Lens"]
    official_arn = official["LensArn"]
    assert official_arn.endswith(":lens/wellarchitected"), (
        f"GetLens of the official lens returned ARN of unexpected shape {official_arn!r}"
    )

    alias_code, alias_message = _refusal(lambda: wa.export_lens(LensAlias="wellarchitected"))
    assert alias_code == "ValidationException", f"export by alias answered {alias_code!r}"
    assert alias_message == "[Validation] Invalid lens alias(allowed value as alias is LensARN)", (
        f"export by alias was refused with message {alias_message!r}"
    )

    arn_code, arn_message = _refusal(lambda: wa.export_lens(LensAlias=official_arn))
    assert arn_code == "ValidationException", f"export by ARN answered {arn_code!r}"
    masked = re.sub(r"arn:aws[a-z-]*:wellarchitected:[a-z0-9-]*:[a-z0-9]*:lens/\S+", "<lens-arn>", arn_message)
    assert masked == (
        "[Validation] <lens-arn> is an AWS official lens. "
        "This operation on AWS official lenses is not currently supported"
    ), f"export by ARN was refused with message {arn_message!r}"

    again = wa.get_lens(LensAlias="wellarchitected")["Lens"]
    assert again["LensArn"] == official_arn, "the official lens changed identity after the refusals"

    own_again = json.loads(wa.export_lens(LensAlias=lens_arn)["LensJSON"])
    assert own_again == own, "the caller's own lens exports differently after the refusals"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
