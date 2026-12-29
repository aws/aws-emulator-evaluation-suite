"""detect-text-reads-rendered-text."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-text-reads-rendered-text"
GROUP = "data-plane"
SERVICES = ["rekognition"]


@tags(
    "axis:happy-path",
    "cap:unclassified",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """DetectText performs real OCR on a rendered image and recovers the exact printed word."""
    image_bytes = _render_text_png("SIMPARITY9182")
    rek = ctx.client("rekognition")
    result = rek.detect_text(Image={"Bytes": image_bytes})

    word_detections = [d for d in result["TextDetections"] if d["Type"] == "WORD"]
    detected_words = {d["DetectedText"] for d in word_detections}
    assert "SIMPARITY9182" in detected_words, f"expected SIMPARITY9182 in OCR output, got {detected_words!r}"

    match = next(d for d in word_detections if d["DetectedText"] == "SIMPARITY9182")
    assert 0.0 <= match["Confidence"] <= 100.0, f"Confidence out of [0,100]: {match['Confidence']!r}"
    bbox = match["Geometry"]["BoundingBox"]
    assert 0.0 <= bbox["Left"] <= 1.0 and 0.0 <= bbox["Top"] <= 1.0, f"bounding box origin out of [0,1]: {bbox!r}"
    assert 0.0 < bbox["Width"] <= 1.0 and 0.0 < bbox["Height"] <= 1.0, f"bounding box size out of (0,1]: {bbox!r}"
    assert result["TextModelVersion"], "TextModelVersion missing from DetectText response"


def _render_text_png(text: str) -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    import io

    font = None
    for candidate in (
        "DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "Arial Bold.ttf",
    ):
        try:
            font = ImageFont.truetype(candidate, 72)
            break
        except OSError:
            continue

    if font is not None:
        img = Image.new("RGB", (700, 160), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        draw.text((20, 30), text, fill=(0, 0, 0), font=font)
    else:
        # No truetype font available anywhere: render with PIL's tiny bitmap default
        # font on a small canvas, then upscale with nearest-neighbor so the blocky
        # (but still sharp, high-contrast) glyphs are large enough for OCR to read.
        small = Image.new("RGB", (260, 40), color=(255, 255, 255))
        draw = ImageDraw.Draw(small)
        draw.text((10, 10), text, fill=(0, 0, 0), font=ImageFont.load_default())
        img = small.resize((260 * 6, 40 * 6), Image.NEAREST)

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
