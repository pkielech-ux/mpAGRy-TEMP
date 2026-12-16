"""Wspólna konfiguracja testów: import pakietu i dostęp do próbek danych."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True


@pytest.fixture
def probka():
    """Zwraca treść pliku z katalogu tests/fixtures."""
    def _probka(nazwa):
        return (ROOT / "tests" / "fixtures" / nazwa).read_text(encoding="utf-8")
    return _probka
