"""create-policy-document-returned-as-verbatim-json-string."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-document-returned-as-verbatim-json-string"
GROUP = "policies"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_policy(iot, name: str) -> None:
    """Delete every non-default version, then the policy itself."""
    for version in iot.list_policy_versions(policyName=name)["policyVersions"]:
        if not version["isDefaultVersion"]:
            iot.delete_policy_version(policyName=name, policyVersionId=version["versionId"])
    iot.delete_policy(policyName=name)


def _document(ctx, client_id: str, action: str, indent: int) -> str:
    """A policy document laid out with ``indent`` spaces and its keys in a non-sorted order."""
    statement = {
        "Effect": "Allow",
        "Action": action,
        "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:client/{client_id}",
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]}, indent=indent)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePolicy and the policy reads carry policyDocument as a JSON-encoded string holding the
    submitted text byte for byte, and version 1 keeps its own text after version 2 becomes default.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-poldoc-")
    first = _document(ctx, name, "iot:Connect", 4)
    second = _document(ctx, name, "iot:Publish", 1)

    raw: dict = {}

    def _capture(http_response, model, **_):
        raw[model.name] = json.loads(http_response.content)

    events = ("CreatePolicy", "GetPolicy", "GetPolicyVersion", "CreatePolicyVersion")
    for op in events:
        iot.meta.events.register(f"after-call.iot.{op}", _capture, unique_id=f"{CHECK}-{op}")
    try:
        iot.create_policy(
            policyName=name, policyDocument=first, tags=[{"Key": "sim2real", "Value": CHECK}]
        )
        ctx.on_cleanup(_teardown(lambda: _drop_policy(iot, name), "ResourceNotFoundException"))
        created_raw = raw.pop("CreatePolicy")

        current_v1 = iot.get_policy(policyName=name)
        get_raw = raw.pop("GetPolicy")

        iot.create_policy_version(policyName=name, policyDocument=second, setAsDefault=True)
        version_raw = raw.pop("CreatePolicyVersion")

        old = iot.get_policy_version(policyName=name, policyVersionId="1")
        old_raw = raw.pop("GetPolicyVersion")
        current_v2 = iot.get_policy(policyName=name)
        get2_raw = raw.pop("GetPolicy")
    finally:
        for op in events:
            iot.meta.events.unregister(f"after-call.iot.{op}", unique_id=f"{CHECK}-{op}")

    for label, body, want in (
        ("CreatePolicy", created_raw, first),
        ("GetPolicy before the new version", get_raw, first),
        ("CreatePolicyVersion", version_raw, second),
        ("GetPolicyVersion 1", old_raw, first),
        ("GetPolicy after the new version", get2_raw, second),
    ):
        doc = body.get("policyDocument")
        assert isinstance(doc, str), (
            f"{label} carried policyDocument as {type(doc).__name__}, expected a JSON string"
        )
        assert doc == want, (
            f"{label} returned a {len(doc)}-character document that differs from the "
            f"{len(want)}-character text submitted: {doc[:160]!r}"
        )

    assert current_v1["defaultVersionId"] == "1", (
        f"a new policy's defaultVersionId is {current_v1['defaultVersionId']!r}, expected '1'"
    )
    assert current_v2["defaultVersionId"] == "2", (
        f"after setAsDefault the defaultVersionId is {current_v2['defaultVersionId']!r}, expected '2'"
    )
    assert old["isDefaultVersion"] is False, (
        f"version 1 still reports isDefaultVersion {old['isDefaultVersion']!r}"
    )
    assert json.loads(old["policyDocument"])["Statement"][0]["Action"] == "iot:Connect", (
        "version 1's document no longer grants iot:Connect after version 2 was made default"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
