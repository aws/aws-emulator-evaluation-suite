"""detect-sentiment-polarity-holds-in-spanish-german-and-japanese."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-sentiment-polarity-holds-in-spanish-german-and-japanese"
GROUP = "sentiment"
SERVICES = ["comprehend"]

_CASES = {
    "es": (
        "Me encanta este hotel. El personal fue amabilísimo y la habitación era preciosa.",
        "Odio este hotel. El personal fue grosero y la habitación estaba sucia y rota.",
    ),
    "de": (
        "Ich liebe dieses Hotel. Das Personal war wunderbar und das Zimmer war traumhaft.",
        "Ich hasse dieses Hotel. Das Personal war unhöflich und das Zimmer war schmutzig.",
    ),
    "ja": (
        "このホテルが大好きです。スタッフはとても親切で、部屋も素晴らしかったです。",
        "このホテルは最悪です。スタッフは失礼で、部屋も汚くて壊れていました。",
    ),
}
_SCORE_KEY = {"POSITIVE": "Positive", "NEGATIVE": "Negative", "NEUTRAL": "Neutral", "MIXED": "Mixed"}


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectSentiment labels a plainly glowing review POSITIVE and a plainly hostile one NEGATIVE in
    Spanish, German and Japanese, and the label is always the class with the highest score.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/how-sentiment.html
    """
    comprehend = ctx.client("comprehend")
    for code, (praise, complaint) in _CASES.items():
        for text, expected in ((praise, "POSITIVE"), (complaint, "NEGATIVE")):
            answer = comprehend.detect_sentiment(Text=text, LanguageCode=code)
            assert answer["Sentiment"] == expected, (
                f"{code}: expected {expected} for {text!r}, got {answer['Sentiment']!r} "
                f"with scores {answer['SentimentScore']!r}"
            )
            scores = answer["SentimentScore"]
            best = max(scores, key=scores.get)
            assert best == _SCORE_KEY[expected], (
                f"{code}: label {expected} but the highest score is {best!r}: {scores!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
