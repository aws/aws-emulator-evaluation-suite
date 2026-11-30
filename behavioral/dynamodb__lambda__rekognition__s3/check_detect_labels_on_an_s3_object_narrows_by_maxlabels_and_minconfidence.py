"""detect-labels-on-an-s3-object-narrows-by-maxlabels-and-minconfidence."""

from __future__ import annotations

import base64

from behavioral_harness import tags

CHECK = "detect-labels-on-an-s3-object-narrows-by-maxlabels-and-minconfidence"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

#: The seeded image: the exact bytes Pillow emits for a 64x64 solid RGB(200,30,30)
#: JPEG at quality 90. Carried as base64 so the check needs no Pillow and cannot drift with a release.
_FIRST_B64 = (
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4R"
    "DgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCABAAEADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDwKiiivzI/uMKKKKACiiigAooooAKKKKACiiigAooooAKKKKAC"
    "iiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA//2Q=="
)

_MAX_LABELS = 10
_MIN_CONFIDENCE = 70
_NARROWED_CONFIDENCE = 95


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectLabels reading an object out of S3 by reference honours MaxLabels as a hard cap and
    MinConfidence as a monotone filter: the MaxLabels=1 answer is the highest-confidence label of the
    MaxLabels=10 answer, and raising MinConfidence only removes labels from it, never adds any.
    """
    s3 = ctx.client("s3")
    rek = ctx.client("rekognition")
    image = base64.b64decode(_FIRST_B64)

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="alpha.jpg", Body=image, ContentType="image/jpeg")

    wide = rek.detect_labels(Image={"S3Object": {"Bucket": bucket, "Name": "alpha.jpg"}},
                             MaxLabels=_MAX_LABELS, MinConfidence=_MIN_CONFIDENCE)
    labels = wide["Labels"]
    # Cardinality FIRST: with no labels every relation below would hold vacuously.
    assert len(labels) >= 2, (
        f"the seeded image must yield at least two labels at MinConfidence {_MIN_CONFIDENCE} for the "
        f"narrowing relations to be observable; DetectLabels returned "
        f"{[(l['Name'], round(l['Confidence'], 1)) for l in labels]!r}"
    )
    assert len(labels) <= _MAX_LABELS, (
        f"MaxLabels {_MAX_LABELS} is a hard cap; got {len(labels)} labels"
    )
    assert all(l["Confidence"] >= _MIN_CONFIDENCE for l in labels), (
        f"every label must clear MinConfidence {_MIN_CONFIDENCE}; got "
        f"{[(l['Name'], round(l['Confidence'], 2)) for l in labels]!r}"
    )
    assert wide.get("LabelModelVersion"), (
        f"DetectLabels reports the model version that produced the answer; got "
        f"{wide.get('LabelModelVersion')!r}"
    )

    top = max(labels, key=lambda l: l["Confidence"])
    capped = rek.detect_labels(Image={"S3Object": {"Bucket": bucket, "Name": "alpha.jpg"}},
                               MaxLabels=1, MinConfidence=_MIN_CONFIDENCE)
    assert len(capped["Labels"]) == 1, (
        f"MaxLabels=1 must return exactly one label; got "
        f"{[l['Name'] for l in capped['Labels']]!r}"
    )
    assert capped["Labels"][0]["Name"] == top["Name"], (
        f"the single label MaxLabels=1 returns is the highest-confidence one from the wide answer "
        f"({top['Name']!r} at {top['Confidence']:.1f}); got {capped['Labels'][0]['Name']!r}"
    )
    assert capped["LabelModelVersion"] == wide["LabelModelVersion"], (
        f"two calls on the same bytes are answered by the same model version; got "
        f"{capped['LabelModelVersion']!r} vs {wide['LabelModelVersion']!r}"
    )

    narrowed = rek.detect_labels(Image={"S3Object": {"Bucket": bucket, "Name": "alpha.jpg"}},
                                 MaxLabels=_MAX_LABELS, MinConfidence=_NARROWED_CONFIDENCE)
    wide_names = {l["Name"] for l in labels}
    narrow_names = {l["Name"] for l in narrowed["Labels"]}
    assert narrow_names <= wide_names, (
        f"raising MinConfidence can only REMOVE labels, never add them; the "
        f"{_NARROWED_CONFIDENCE} answer holds {sorted(narrow_names - wide_names)!r} which the "
        f"{_MIN_CONFIDENCE} answer does not"
    )
    assert all(l["Confidence"] >= _NARROWED_CONFIDENCE for l in narrowed["Labels"]), (
        f"every label in the narrowed answer must clear {_NARROWED_CONFIDENCE}; got "
        f"{[(l['Name'], round(l['Confidence'], 2)) for l in narrowed['Labels']]!r}"
    )
    assert narrow_names == {l["Name"] for l in labels if l["Confidence"] >= _NARROWED_CONFIDENCE}, (
        f"the narrowed answer is exactly the wide answer filtered on confidence — the threshold is "
        f"applied to the SAME scores, not re-scored; got {sorted(narrow_names)!r} against "
        f"{sorted(l['Name'] for l in labels if l['Confidence'] >= _NARROWED_CONFIDENCE)!r}"
    )


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-scn-images-")
    kwargs = {"Bucket": name}
    # us-east-1 is CreateBucket's own default region; passing a LocationConstraint
    # for it is rejected with InvalidLocationConstraint, so it must be omitted only there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Empty then delete the bucket this check created; a failed delete raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
