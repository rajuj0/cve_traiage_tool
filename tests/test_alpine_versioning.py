"""Alpine apk version comparison edge cases."""
from cve_triage.versioning import apk_vercmp, is_vulnerable


def test_revision_ordering():
    assert apk_vercmp("1.36.1-r15", "1.36.1-r19") < 0
    assert apk_vercmp("3.3.2-r4", "3.3.2-r3") > 0
    assert apk_vercmp("1.2.5-r0", "1.2.5-r9") < 0


def test_upstream_beats_revision():
    # newer upstream outranks any revision of an older upstream
    assert apk_vercmp("1.37.0-r12", "1.36.1-r30") > 0


def test_numeric_segments_not_lexical():
    assert apk_vercmp("1.10.0-r0", "1.9.0-r0") > 0
    assert apk_vercmp("8.5.0-r0", "8.6.0-r0") < 0


def test_trailing_letter():
    assert apk_vercmp("1.1.1w-r0", "1.1.1f-r0") > 0
    assert apk_vercmp("1.1.1-r0", "1.1.1a-r0") < 0


def test_missing_revision_is_zero():
    assert apk_vercmp("1.2.3", "1.2.3-r0") == 0
    assert apk_vercmp("1.2.3", "1.2.3-r1") < 0


def test_pre_release_suffix_sorts_lower():
    assert apk_vercmp("1.2.0_pre1", "1.2.0") < 0


def test_equal():
    assert apk_vercmp("2.6.3-r0", "2.6.3-r0") == 0


def test_is_vulnerable_helper():
    assert is_vulnerable("1.36.1-r15", "1.36.1-r19") is True
    assert is_vulnerable("3.3.2-r4", "3.3.2-r3") is False
