"""detect-dominant-language-names-ten-languages-by-code."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "detect-dominant-language-names-ten-languages-by-code"
GROUP = "language-identification"
SERVICES = ["comprehend"]

# One unambiguous sentence per language, each well above the 20-character guidance.
_SENTENCES = {
    "en": "The weather is lovely today, so we are going for a long walk in the park.",
    "es": "Hoy hace un tiempo estupendo, así que vamos a dar un largo paseo por el parque.",
    "fr": "Il fait très beau aujourd'hui, alors nous allons faire une longue promenade au parc.",
    "de": "Das Wetter ist heute herrlich, deshalb machen wir einen langen Spaziergang im Park.",
    "it": "Oggi il tempo è splendido, quindi faremo una lunga passeggiata nel parco.",
    "pt": "O tempo está ótimo hoje, então vamos fazer um longo passeio pelo parque.",
    "ja": "今日はとても良い天気なので、公園で長い散歩をするつもりです。",
    "zh": "今天天气很好，所以我们打算去公园里散步很长时间。",
    "ar": "الطقس رائع اليوم، لذلك سنذهب في نزهة طويلة في الحديقة.",
    "hi": "आज मौसम बहुत अच्छा है, इसलिए हम पार्क में लंबी सैर करने जा रहे हैं।",
}


@tags("axis:happy-path", "cap:unclassified", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DetectDominantLanguage ranks the exact RFC 5646 code of each of ten languages first, and the
    batch call names the same top code for every document under its own Index.

    Reference: https://docs.aws.amazon.com/comprehend/latest/dg/how-languages.html
    """
    comprehend = ctx.client("comprehend")
    single_top = {}
    for code, sentence in _SENTENCES.items():
        ranked = comprehend.detect_dominant_language(Text=sentence)["Languages"]
        assert ranked, f"{code}: DetectDominantLanguage returned no languages for {sentence!r}"
        scores = [entry["Score"] for entry in ranked]
        assert scores == sorted(scores, reverse=True), (
            f"{code}: Languages are not ordered by descending Score: {ranked!r}"
        )
        single_top[code] = ranked[0]["LanguageCode"]
    wrong = {code: top for code, top in single_top.items() if top != code}
    assert not wrong, f"top language code differs from the sentence's language: {wrong!r}"

    codes = list(_SENTENCES)
    batch = comprehend.batch_detect_dominant_language(TextList=[_SENTENCES[c] for c in codes])
    assert batch["ErrorList"] == [], f"batch reported per-document errors: {batch['ErrorList']!r}"
    batch_top = {codes[item["Index"]]: item["Languages"][0]["LanguageCode"] for item in batch["ResultList"]}
    assert batch_top == single_top, (
        f"batch top codes {batch_top!r} differ from the single-document answers {single_top!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
