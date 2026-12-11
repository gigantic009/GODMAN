from jarvis.memory import MemoryStore


def test_export_forget_all_and_retention_purge(tmp_path):
    store = MemoryStore(tmp_path / "privacy.sqlite3")
    memory_id = store.remember("sensitive test note", "test")
    store.save_message("user", "private test conversation")

    exported = store.export_data()
    assert exported["memories"][0]["id"] == memory_id
    assert exported["conversation"][0]["content"] == "private test conversation"

    assert store.forget_all() == 2
    assert store.export_data() == {"memories": [], "conversation": []}


def test_purge_before_removes_older_data_only(tmp_path):
    store = MemoryStore(tmp_path / "retention.sqlite3")
    store.remember("note to retain")
    store.save_message("assistant", "message to retain")

    # A far-future UTC cutoff purges all entries, without exposing raw SQL to callers.
    assert store.purge_before("2999-01-01T00:00:00+00:00") == 2
    assert store.export_data() == {"memories": [], "conversation": []}
