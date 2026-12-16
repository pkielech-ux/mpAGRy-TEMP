#!/usr/bin/env python3
"""Usuwa starą historię mpagr:hist:* z Redisa.

Domyślnie tryb próbny (DRY-RUN):
  python3 bin/redis_history_cleanup.py

Usunięcie wszystkich starych ZSET-ów historii:
  python3 bin/redis_history_cleanup.py --apply

Pozostawienie ostatnich 10 próbek na login:
  python3 bin/redis_history_cleanup.py --keep 10 --apply

Nie usuwa cache sesji, kolejki zadań, akcji ani danych w SQL.
"""
import argparse
import sys
import time
from pathlib import Path

import redis

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from application.config import ConfigLoader  # noqa: E402


def main():
    """Przegląda klucze historii i usuwa je lub przycina."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", help="domyślnie MPAGR_CONFIG lub data/config.json")
    parser.add_argument("--keep", type=int, default=0,
                        help="0=usuń całość; N=zostaw N ostatnich próbek")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    # ConfigLoader podstawia ${ZMIENNE}, tak jak aplikacja.
    cfg = ConfigLoader(args.config).getConfig()

    rc = cfg.get("redis", {})
    prefix = rc.get("prefix", "mpagr")

    r = redis.Redis(
        host=rc.get("host", "127.0.0.1"),
        port=int(rc.get("port", 6379)),
        db=int(rc.get("db", 0)),
        password=rc.get("password") or None,
        decode_responses=True,
        socket_timeout=30,
    )

    pattern = prefix + ":hist:*"
    keep = max(0, args.keep)
    found = 0
    changed = 0
    removed = 0
    bytes_before = 0

    print("Tryb:", "APPLY" if args.apply else "DRY-RUN")
    print("Wzorzec:", pattern, "| keep:", keep)

    cursor = 0
    while True:
        cursor, keys = r.scan(cursor=cursor, match=pattern, count=500)
        for key in keys:
            found += 1
            try:
                if r.type(key) != "zset":
                    continue

                size = r.zcard(key)
                bytes_before += size

                if keep == 0:
                    if args.apply:
                        r.unlink(key)
                    removed += 1
                else:
                    # ZSET jest posortowany rosnąco po score, więc od początku są najstarsze elementy.
                    to_remove = max(0, size - keep)
                    if to_remove:
                        if args.apply:
                            r.zremrangebyrank(key, 0, to_remove - 1)
                        changed += 1
            except Exception as exc:
                print("BŁĄD", key, exc)

            if found % 1000 == 0:
                print("Przetworzono kluczy:", found, flush=True)

        if cursor == 0:
            break

    # histlast to cache fingerprintów starego mechanizmu, bez danych klientów.
    histlast = prefix + ":histlast"
    if args.apply and keep == 0:
        r.unlink(histlast)

    print("Kluczy historii:", found)
    print("ZSET-ów do usunięcia:", removed)
    print("ZSET-ów do przycięcia:", changed)
    print("Szacowana liczba próbek:", bytes_before)

    if not args.apply:
        print("DRY-RUN: nic nie zmieniono. Dodaj --apply.")


if __name__ == "__main__":
    main()