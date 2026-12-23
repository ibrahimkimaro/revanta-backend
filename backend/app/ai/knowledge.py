"""Hot-reloading TF-IDF keyword retriever over backend/app/ai/rovanta_knowledge/*.md."""

from __future__ import annotations

import math
import re
from pathlib import Path

DIR = Path(__file__).parent / "rovanta_knowledge"
ALWAYS = "ai_behavior.md"
SKIP = {"README.md", ALWAYS}
FALLBACK = "rovanta_platform.md"
STOP = set(
    "the and for are with this that from have has not but into any all our out is it to of in on a an i my me we be as at "
    "by or if so there here was were will would should could been being its also than then them they their "
    "how what who why where when which can does do did you your about am im please want need "
    "na ya wa za kwa ni la cha vya au ila kama hii hizi hapa pale nini vipi je tafadhali".split()
)
PHRASE_BONUS = 2.5
MIN_SCORE = 1.5

_cache: dict = {"stamp": None, "chunks": [], "idf": {}}


def _stem(w: str) -> str:
    for _ in range(2):
        if w.endswith("ies") and len(w) > 4:
            w = w[:-3] + "y"
            continue
        for suffix in ("ation", "ing", "ed", "es", "s"):
            if w.endswith(suffix) and len(w) - len(suffix) >= 3:
                w = w[: -len(suffix)]
                break
    return w[:5]


def _words(text: str) -> set[str]:
    return {_stem(w) for w in re.findall(r"[a-z0-9]{2,}", text.lower()) if w not in STOP}


def _phrases(text: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9]{2,}", text.lower())
    return {
        f"{_stem(a)} {_stem(b)}"
        for a, b in zip(tokens, tokens[1:])
        if a not in STOP or b not in STOP
    }


def _chunks() -> list[tuple[str, str, str, set, set, set]]:
    if not DIR.exists():
        return []
    files = sorted(DIR.glob("*.md"))
    stamp = tuple((p.name, p.stat().st_mtime_ns) for p in files)
    if stamp != _cache["stamp"]:
        out = []
        for p in files:
            if p.name in SKIP:
                continue
            title = p.stem.replace("_", " ")
            for block in re.split(r"\n\s*\n", p.read_text(encoding="utf-8")):
                block = block.strip()
                if not block:
                    continue
                first, _, rest = block.partition("\n")
                if first.startswith("#") and not rest:
                    title = first.lstrip("# ").strip()
                    continue
                own = first.lstrip("# ").strip() if first.startswith("#") else ""
                out.append(
                    (p.name, title, block, _words(own) or _words(p.stem), _words(block), _phrases(block))
                )
        count = len(out) or 1
        seen: dict[str, int] = {}
        for *_, head, body, _pairs in out:
            for w in head | body:
                seen[w] = seen.get(w, 0) + 1
        _cache.update(
            stamp=stamp,
            chunks=out,
            idf={w: math.log(1 + count / n) for w, n in seen.items()},
        )
    return _cache["chunks"]


def relevant_knowledge(query: str, k: int = 4, max_chars: int = 2400) -> str:
    chunks = _chunks()
    idf = _cache["idf"]
    q, phrases = _words(query), _phrases(query)

    def score(head: set, body: set, pairs: set) -> float:
        return (
            sum(idf.get(w, 0) for w in q & body)
            + sum(idf.get(w, 0) for w in q & head)
            + PHRASE_BONUS * len(phrases & pairs)
        )

    scored = sorted(
        (
            (score(head, body, pairs), file, heading, text)
            for file, heading, text, head, body, pairs in chunks
        ),
        key=lambda s: -s[0],
    )
    picked = [s for s in scored[:k] if s[0] >= MIN_SCORE]
    if not picked:
        picked = [s for s in scored if s[1] == FALLBACK][:3]

    always = (DIR / ALWAYS).read_text(encoding="utf-8") if (DIR / ALWAYS).exists() else ""
    body = "\n\n".join(f"[{heading}]\n{text}" for _, _, heading, text in picked)
    return f"{always}\n\n## MyRydeLink Knowledge\n{body}"[: max_chars + len(always)]
