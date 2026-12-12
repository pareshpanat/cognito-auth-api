"""The README loads .env with ``source``, so values must not carry trailing comments."""
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parent.parent / ".env.example"


def test_every_setting_line_is_a_plain_assignment():
    for line in EXAMPLE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, separator, value = line.partition("=")
            assert separator and name.isidentifier(), line
            assert not any(char.isspace() or char == "#" for char in value), line
