"""start-resource-evaluation-without-schema-type-accepted."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "start-resource-evaluation-without-schema-type-accepted"
GROUP = "resource-evaluation"
SERVICES = ["config"]


def _evaluations_in(cfg, context_id):
    """Every ResourceEvaluationId listed under one evaluation context, all pages read."""
    ids, token = [], None
    while True:
        kwargs = {"Filters": {"EvaluationContextIdentifier": context_id}}
        if token:
            kwargs["NextToken"] = token
        page = cfg.list_resource_evaluations(**kwargs)
        ids.extend(r["ResourceEvaluationId"] for r in page.get("ResourceEvaluations", []))
        token = page.get("NextToken")
        if not token:
            return ids


def _listed(cfg, context_id, evaluation_id, limit_s):
    deadline = time.monotonic() + limit_s
    while True:
        ids = _evaluations_in(cfg, context_id)
        if evaluation_id in ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation never listed under its context; listed {len(ids)}")
        time.sleep(2)


def _minted(evaluation_id, which):
    """Assert a ResourceEvaluationId is the model's shape: a 1..128 character string, no whitespace."""
    assert isinstance(evaluation_id, str) and 1 <= len(evaluation_id) <= 128, (
        f"the {which} evaluation id is a {type(evaluation_id).__name__} of length "
        f"{len(evaluation_id) if isinstance(evaluation_id, str) else 'n/a'}"
    )
    assert not any(ch.isspace() for ch in evaluation_id), f"the {which} evaluation id holds whitespace"
    return evaluation_id


def _start(ctx, cfg, resource_id, context_id, schema_type):
    details = {
        "ResourceId": resource_id,
        "ResourceType": "AWS::S3::Bucket",
        "ResourceConfiguration": json.dumps({"BucketName": resource_id}),
    }
    if schema_type:
        details["ResourceConfigurationSchemaType"] = schema_type
    return cfg.start_resource_evaluation(
        EvaluationMode="PROACTIVE",
        EvaluationContext={"EvaluationContextIdentifier": context_id},
        ResourceDetails=details,
    )["ResourceEvaluationId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """StartResourceEvaluation accepts resource details that omit ResourceConfigurationSchemaType: the
    evaluation is minted, listed under its own context and summarised for the submitted resource.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_ResourceDetails.html
    """
    cfg = ctx.client("config")
    typed_id = ctx.unique_name("sim2real-typed-bucket-").lower()
    untyped_id = ctx.unique_name("sim2real-untyped-bucket-").lower()
    typed_ctx = ctx.unique_name("sim2real-typed-ctx-")
    untyped_ctx = ctx.unique_name("sim2real-untyped-ctx-")

    typed = _minted(_start(ctx, cfg, typed_id, typed_ctx, "CFN_RESOURCE_SCHEMA"), "typed")
    untyped = _minted(_start(ctx, cfg, untyped_id, untyped_ctx, None), "untyped")
    assert untyped != typed, "two evaluations of different resources shared one id"

    assert _listed(cfg, typed_ctx, typed, 90) == [typed], "the typed context lists other evaluations"
    assert _listed(cfg, untyped_ctx, untyped, 90) == [untyped], (
        "the untyped context lists other evaluations"
    )

    typed_summary = cfg.get_resource_evaluation_summary(ResourceEvaluationId=typed)
    untyped_summary = cfg.get_resource_evaluation_summary(ResourceEvaluationId=untyped)
    for summary, resource_id, context_id in (
        (typed_summary, typed_id, typed_ctx),
        (untyped_summary, untyped_id, untyped_ctx),
    ):
        details = summary["ResourceDetails"]
        assert (details["ResourceId"], details["ResourceType"]) == (resource_id, "AWS::S3::Bucket"), (
            f"the summary describes {details!r}"
        )
        assert json.loads(details["ResourceConfiguration"]) == {"BucketName": resource_id}, (
            f"the summary's configuration is {details['ResourceConfiguration']!r}"
        )
        assert summary["EvaluationMode"] == "PROACTIVE", f"mode {summary['EvaluationMode']!r}"
        assert summary["EvaluationContext"]["EvaluationContextIdentifier"] == context_id, (
            f"context {summary['EvaluationContext']!r}"
        )
    typed_keys = sorted(typed_summary["ResourceDetails"])
    untyped_keys = sorted(untyped_summary["ResourceDetails"])
    expected_keys = ["ResourceConfiguration", "ResourceId", "ResourceType"]
    assert (typed_keys, untyped_keys) == (expected_keys, expected_keys), (
        f"summary detail keys typed {typed_keys!r} untyped {untyped_keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
