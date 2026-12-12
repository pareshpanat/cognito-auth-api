from app.email_limiter import EmailLimiter


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def test_requests_over_the_limit_are_refused():
    limiter = EmailLimiter(2, 60, clock=Clock())
    assert [limiter.allow("a@b.co") for _ in range(3)] == [True, True, False]


def test_the_window_slides():
    clock = Clock()
    limiter = EmailLimiter(2, 60, clock=clock)
    limiter.allow("a@b.co")
    clock.now += 30
    limiter.allow("a@b.co")
    clock.now += 31           # the first request is now older than the window
    assert limiter.allow("a@b.co") is True
    assert limiter.allow("a@b.co") is False


def test_refused_requests_do_not_extend_the_block():
    clock = Clock()
    limiter = EmailLimiter(1, 60, clock=clock)
    limiter.allow("a@b.co")
    clock.now += 59
    assert limiter.allow("a@b.co") is False
    clock.now += 2
    assert limiter.allow("a@b.co") is True


def test_case_and_spaces_do_not_bypass_the_limit():
    limiter = EmailLimiter(1, 60, clock=Clock())
    limiter.allow("Ada@Example.com")
    assert limiter.allow(" ada@example.com ") is False
