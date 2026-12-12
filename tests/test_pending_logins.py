from app.pending_logins import PendingLoginStore


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_pop_returns_the_stored_data():
    store = PendingLoginStore(ttl=60)
    store.put("state-1", {"verifier": "v"})
    assert store.pop("state-1") == {"verifier": "v"}


def test_state_is_single_use():
    store = PendingLoginStore(ttl=60)
    store.put("state-1", {"verifier": "v"})
    store.pop("state-1")
    assert store.pop("state-1") is None


def test_unknown_state_returns_none():
    assert PendingLoginStore().pop("nope") is None


def test_entries_expire_after_the_ttl():
    clock = Clock()
    store = PendingLoginStore(ttl=60, clock=clock)
    store.put("state-1", {"verifier": "v"})
    clock.now += 59
    assert len(store) == 1
    clock.now += 2
    assert store.pop("state-1") is None
    assert len(store) == 0


def test_expired_entries_are_purged_on_write():
    clock = Clock()
    store = PendingLoginStore(ttl=10, clock=clock)
    store.put("old", {})
    clock.now += 11
    store.put("new", {})
    assert len(store) == 1
