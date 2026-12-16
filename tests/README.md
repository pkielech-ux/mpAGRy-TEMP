# Testy

```bash
python3 -m pip install pytest
python3 -m pytest -q tests
```

Próbki w `fixtures/` to dane RAW z urządzeń po anonimizacji (adresy z pul
dokumentacyjnych, fikcyjne loginy i MAC). Aplikacja pobiera z accel-ppp
również kolumnę `username`.

| Plik | Źródło |
|---|---|
| `ne8000_access_user_verbose.txt` | NE8000: `display access-user username <login> verbose` |
| `ne8000_gnmi_access_table.json` | NE8000: `gnmic get` na `access-table[access-index=N]` |
| `accel_show_sessions.txt` | accel-ppp: `accel-cmd show sessions ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,rate-limit,state,rx-bytes-raw,tx-bytes-raw,rx-pkts,tx-pkts,uptime-raw` |
