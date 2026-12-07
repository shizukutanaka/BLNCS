import json
import logging

from blncs.search.multilingual_search import Language, TranslationService


def test_non_object_translation_cache_is_ignored_with_reason(tmp_path, caplog):
    """A JSON array cache must not poison later translation writes"""
    cache_file = tmp_path / "translation_cache.json"
    cache_file.write_text(json.dumps([]), encoding="utf-8")

    service = TranslationService()
    service.cache_file = cache_file

    with caplog.at_level(logging.ERROR, logger="blncs.search.multilingual_search"):
        service.load_cache()

    assert service.translation_cache == {}
    assert "cache root must be a JSON object" in caplog.text
    assert "got list" in caplog.text

    # The next translation must still be able to populate an in-memory cache.
    assert service.translate_text("technology", Language.JA, Language.EN) == "技術"


def test_object_translation_cache_still_loads(tmp_path):
    cache_file = tmp_path / "translation_cache.json"
    cache_data = {"technology:en:ja": "技術"}
    cache_file.write_text(json.dumps(cache_data), encoding="utf-8")

    service = TranslationService()
    service.cache_file = cache_file
    service.load_cache()

    assert service.translation_cache == cache_data
    assert service.translate_text("technology", Language.JA, Language.EN) == "技術"
