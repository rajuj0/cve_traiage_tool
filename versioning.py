"""Alpine apk version comparison."""
from __future__ import annotations

import re
from typing import List, Tuple

# A version carrying one of these suffixes sorts before the plain version
# (1.2.0_pre1 < 1.2.0). "_p" post-releases are deliberately absent; full apk
# semantics aren't implemented.
_PRE_RELEASE = ("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg")


def _split_revision(version: str) -> Tuple[str, int]:
    v = (version or "").strip()
    if "-r" in v:
        main, _, rev = v.rpartition("-r")
        if rev.isdigit():
            return main, int(rev)
    return v, 0


def _split_suffix(main: str) -> Tuple[str, str]:
    base, _, suffix = main.partition("_")
    return base, suffix


def _tokens(base: str) -> List[Tuple[int, object]]:
    tokens: List[Tuple[int, object]] = []
    for run in re.findall(r"\d+|[A-Za-z]+", base):
        if run.isdigit():
            tokens.append((0, int(run)))
        else:
            tokens.append((1, run))
    return tokens


def _cmp_tokens(a: List[Tuple[int, object]], b: List[Tuple[int, object]]) -> int:
    for (ka, va), (kb, vb) in zip(a, b):
        if ka != kb:
            # A numeric run sorts before an alphabetic one at the same position.
            return -1 if ka < kb else 1
        if va != vb:
            return -1 if va < vb else 1
    # Shared tokens all equal, so the longer version wins (1.2.1 > 1.2).
    return (len(a) > len(b)) - (len(a) < len(b))


def _suffix_rank(suffix: str) -> int:
    if not suffix:
        return 0
    head = re.match(r"[A-Za-z]+", suffix)
    if head and head.group(0).lower() in _PRE_RELEASE:
        return -1
    # Unknown suffix: fall back to neutral rank and let text comparison decide.
    return 0


def apk_vercmp(a: str, b: str) -> int:
    """Return -1, 0, or 1 for Alpine versions a vs b."""
    main_a, rev_a = _split_revision(a)
    main_b, rev_b = _split_revision(b)

    base_a, suf_a = _split_suffix(main_a)
    base_b, suf_b = _split_suffix(main_b)

    cmp = _cmp_tokens(_tokens(base_a), _tokens(base_b))
    if cmp != 0:
        return cmp

    ra, rb = _suffix_rank(suf_a), _suffix_rank(suf_b)
    if ra != rb:
        return -1 if ra < rb else 1
    if suf_a != suf_b:
        return -1 if suf_a < suf_b else 1

    return (rev_a > rev_b) - (rev_a < rev_b)


def is_vulnerable(installed: str, fixed: str) -> bool:
    return apk_vercmp(installed, fixed) < 0
