# MPAGR - dokumentacja operacyjna

**Wersja dokumentu:** 1.13 (2026-12-18)  
**Dotyczy:** proces `main.py`, API HTTP, konsola web `/ui`, konsola SSH, konsola lokalna  
**Repozytorium:** `https://git.system.multiplay.pl/di/mpagry`

---

## 1. Czym jest MPAGR

MPAGR (**M**ulti**P**lay **AGR** manager) pilnuje spójności sesji PPPoE między trzema światami:

| Warstwa | Źródło danych | Protokół |
|---|---|---|
| Routery sprzętowe | Huawei NE8000, `display access-user` (pierwszy odczyt i awaryjnie) | SSH |
| Routery sprzętowe | Huawei NE8000, tabela `access-table` (kolejne odczyty) | gNMI (`gnmic`) |
| Soft-routery | accel-ppp, `show sessions` | Telnet/TCP |
| Stan oczekiwany | bazy ISAS / MMS / radius / wwnet / test / deny | MySQL / PgSQL |

Cykl pracy wątku `PPPoE_WATCH`:

1. odczyt sesji z routerów -> `cl_actual`
2. zapis do cache (Redis)
3. odczyt stanu oczekiwanego z baz -> `cl_isas`
4. uzupełnienie danych (client_id, band, abonament)
5. `DeepDiff(cl_actual, cl_isas)`
6. decyzje:
   - zmiana prędkości -> CoA (NE8000) lub `terminate` (accel)
   - zmiana IPv6 / IPv6-PD / login -> Disconnect (NE8000) lub `terminate` (accel)
   - sesja nieznana źródłom -> wg `orphan_policy`
   - pozostałe zmiany -> tylko raport
7. wykonanie akcji + wpis w logu akcji

Bezpieczniki: `dry_run`, `orphan_policy=report`, `missing_guard`, `action_cooldown`, tryb routera `monitor`, `safety.allow_router_cut=false`.

---

## 2. Architektura

```
przegladarka ---HTTP---> API + /ui  :8088
                            |
klient SSH ----SSH----> konsola SSH :55200
                            |
                        main.py run
                     /       |        \
          PPPoE_WATCH     JOBS     petla statusu
                |            |
         +------+------+     |
         |             |     |
      NE8000        accel    Redis (cache, jobs, log)
    (SSH, gNMI)     (TCP)
         |             |
         +------+------+
                |
        MySQL / PgSQL (stan oczekiwany, historia sesji)
```

Jeden proces `main.py run` uruchamia: API razem z `/ui`, serwer SSH (jeśli `ssh.enabled`), wątek `PPPoE_WATCH`, wątki gNMI (jeśli `gnmi.enabled`), wątek `JOBS` oraz pętlę statusu. Dzięki temu jedno `systemctl restart mpagr` restartuje całość.

---

## 3. Wymagania systemowe

| Element | Minimum | Uwagi |
|---|---|---|
| System | Debian 12/13 | instalator sprawdza `/etc/debian_version` |
| Python | 3.10+ | w praktyce 3.13 w venv |
| RAM | 512 MB | ok. 7000 sesji zajmuje 300-500 MB |
| Dysk | 1 GB | logi rotowane przez aplikację |
| Redis | 5+ | lokalnie, usługa `redis-server` |
| PAM | `libpam0g`, `libpam-modules` | logowanie kontami systemowymi |
| gnmic | `/usr/local/bin/gnmic` | wymagany dla telemetrii; instalator go nie instaluje |
| Sieć | SSH i gNMI (57400) do AGR, TCP 55200 do accel | z maszyny MPAGR |

### 3.1 Pakiety apt

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip \
  git ca-certificates curl \
  redis-server \
  libpam0g libpam-modules \
  openssh-client sshpass \
  iproute2 procps jq
```

| Pakiet | Przeznaczenie |
|---|---|
| `python3-venv`, `python3-pip` | virtualenv i `pip install -r requirements.txt` |
| `git` | klonowanie i aktualizacja repozytorium |
| `ca-certificates` | TLS do GitLaba i do API |
| `curl` | testy API |
| `redis-server` | cache sesji, kolejka zadań, historia, log |
| `libpam0g`, `libpam-modules` | `pam_unix`, `unix_chkpwd` dla logowania ludzi |
| `openssh-client` | testy SSH do AGR, `ssh-keygen` dla klucza hosta |
| `sshpass` | opcjonalnie, testy haseł (nie do produkcji) |
| `iproute2`, `procps` | `ss`, `ps`, load average |
| `jq` | czytelne odpowiedzi API |

Opcjonalnie `nodejs` - wyłącznie do sprawdzania składni JS w `application/web.py` (`node --check`). Nie jest potrzebny w czasie działania.

---

## 4. Instalacja

### 4.1 Klucz deploy do GitLaba (zalecane)

```bash
sudo install -d -m 0700 /etc/mpagr
sudo ssh-keygen -t ed25519 -N "" -C "mpagr@$(hostname)" -f /etc/mpagr/deploy_key
sudo chmod 600 /etc/mpagr/deploy_key
sudo cat /etc/mpagr/deploy_key.pub
```

Klucz publiczny dodaj w GitLabie jako **Deploy Key** z prawem tylko do odczytu dla projektu `di/mpagry`.

### 4.2 Instalacja

```bash
# diagnostyka
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagry.sh --check

# instalacja
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagry.sh --install
```

Instalator wykonuje kolejno: pakiety apt, konto i grupa usługi, katalogi, `git clone`, `venv` + `pip install`, startowa konfiguracja (jeśli brak), `/etc/mpagr/mpagr.env` z wygenerowanym sekretem sesji, klucz hosta SSH, `/etc/pam.d/mpagr`, `redis-server`, unit systemd, weryfikacja, start.

### 4.3 Katalogi tworzone przez instalator

| Ścieżka | Właściciel | Prawa | Zawartość |
|---|---|---|---|
| `/opt/mpagr` | root:mpagr | 0755 | kod z Git + `.venv` |
| `/etc/mpagr` | root:mpagr | 0750 | konfiguracja i sekrety |
| `/etc/mpagr/data/config.json` | root:mpagr | 0640 | aktywna konfiguracja |
| `/etc/mpagr/mpagr.env` | root:root | 0600 | hasła i sekrety |
| `/etc/mpagr/ssh/` | root:mpagr | 0750 | klucz hosta konsoli SSH |
| `/var/lib/mpagr` | mpagr:mpagr | 0750 | historia konsoli, docs |
| `/var/log/mpagr` | mpagr:mpagr | 0750 | `mpagr.log` + rotacja |
| `/opt/mpagr/cache` | mpagr:mpagr | 0750 | lock procesu, pliki tymczasowe |

### 4.4 Kroki obowiązkowe po instalacji

```bash
# 1) sekrety
sudoedit /etc/mpagr/mpagr.env
sudo chmod 600 /etc/mpagr/mpagr.env

# 2) routery i soft-routery
sudoedit /etc/mpagr/data/config.json

# 3) weryfikacja
cd /opt/mpagr
sudo -u mpagr .venv/bin/python main.py status
sudo -u mpagr .venv/bin/python main.py poll

# 4) restart
sudo systemctl restart mpagr
```

Startowa konfiguracja ma `"dry_run": true` oraz `accel.mode: "monitor"`. Nic nie zostanie rozłączone, dopóki świadomie nie zmienisz tych wartości.

### 4.5 Aktualizacja

```bash
sudo MPAGR_DEPLOY_KEY=/etc/mpagr/deploy_key ./deploy/install_mpagry.sh --upgrade
```

Aktualizacja robi `git fetch` i `reset --hard`, reinstalację zależności, weryfikację i restart. Konfiguracja oraz plik env nie są ruszane. Jeśli w `/opt/mpagr` są lokalne zmiany, instalator przerwie pracę, żeby ich nie zgubić.

### 4.6 Deinstalacja

```bash
sudo ./deploy/install_mpagry.sh --uninstall          # dane zostaja
sudo ./deploy/install_mpagry.sh --uninstall --purge  # usuwa tez dane i konto
```

---

## 5. Użytkownicy, grupy, uprawnienia

### 5.1 Konto usługi

| Konto | Typ | Grupy | Przeznaczenie |
|---|---|---|---|
| `mpagr` | systemowe, `nologin` | `mpagr`, `shadow` | proces `main.py run`, konsola SSH, odczyt `/etc/shadow` dla PAM |

Konto nie ma praw roota ani shella. `CAP_DAC_OVERRIDE` w unicie systemd jest jedynym obejściem uprawnień i dotyczy wyłącznie odczytu plików przez `pam_unix`.

### 5.2 Grupy dla ludzi

Uprawnienia wynikają z grup systemowych Linux mapowanych na role w `auth.pam.role_map`.

| Grupa Linux | Rola MPAGR | Uprawnienia |
|---|---|---|
| `mpagr-admin` lub `wheel` | `admin` | wszystko, także `POST /mem/{key}` i lista dostępów |
| `mpagr-operator` lub `sudo` (także `adm`) | `operator` | odczyt, CoA, rozłączanie, logi, konsola |
| `mpagr-noc` | `noc` | odczyt, CoA, rozłączanie, logi |
| `mpagr-helpdesk` | `helpdesk` | odczyt i zmiana prędkości (CoA), bez rozłączania i logów |
| `mpagr-readonly` | `readonly` | tylko odczyt sesji, diagnostyki i logowań |
| brak dopasowania | `auth.pam.default_role` | domyślnie `readonly` |

Uwaga: bez `auth.pam.require_group` zalogować się może każde konto systemowe Linux z hasłem i dostaje co najmniej `default_role`. Ustaw `require_group` (np. `mpagr`) i dodaj do niej osoby, które mają mieć dostęp. Członkowie `wheel`, `sudo` i `adm` dostają role `admin` i `operator` automatycznie. Jeśli nie chcesz tego mapowania, podaj własne `role_map`. Ostrzeżenia o takich ustawieniach pojawiają się w logu przy starcie i w widoku „Dostępy”.

```bash
sudo groupadd -f mpagr-admin
sudo groupadd -f mpagr-operator
sudo groupadd -f mpagr-noc
sudo groupadd -f mpagr-readonly

sudo usermod -aG mpagr-admin pkielech
```

Weryfikacja mapowania:

```bash
cd /opt/mpagr
.venv/bin/python -m application.auth --groups pkielech
.venv/bin/python -m application.auth --pam-test pkielech
```

### 5.3 Role i zakresy

| Rola | `scopes` |
|---|---|
| `admin` | read, coa, terminate, shell, logs, admin |
| `operator` | read, coa, terminate, shell, logs |
| `noc` | read, coa, terminate, logs |
| `helpdesk` | read, coa |
| `readonly` | read |

| Zakres | Endpointy |
|---|---|
| `read` | `GET`: sesje, diagnostyka, logowania, blokady, zadania, statystyki; `/guide` i `/docs` |
| `coa` | `POST /coa` |
| `terminate` | `POST /disconnect`, `/diag/terminate`, `/diag/terminate/bulk`, `/diag/refresh`, `/poll`, `/refresh`, dodawanie i usuwanie blokad (`/radius/deny`) |
| `logs` | `GET /log`, `/logs/meta`, `/logs/search`, `/logs/download` |
| `shell` | konsola SSH i lokalna |
| `admin` | `POST /mem/{key}`, `GET /auth/access`, zapis przez proxy Grafany, pełne dane `auth` w `/me` i `/health` |

Rola nieznana albo zakresy wpisane w `scopes` klucza zastępują domyślne zakresy roli. Klucz z własnymi `scopes` bez `logs` nie czyta logów. Rola `admin` ma zawsze wszystko.

Rozłączanie po dowolnym polu (`field` puste albo `all`) z `force` wymaga roli `admin`, a kryterium musi mieć co najmniej 3 znaki. Zmiany (`/coa`, `/disconnect`, `/diag/terminate`, odświeżanie, blokady) są zapisywane w logu razem z nazwą konta lub klucza.

Widok „Dostępy” (tylko admin) i `GET /auth/access` pokazują role, zakresy, klucze API bez sekretów, mapę grup i konta lokalne oraz ostrzeżenia o ustawieniach obniżających bezpieczeństwo. Przyciski rozłączania, zakładki „Rozłączanie” i „Logi” są ukryte dla kont, które nie mają odpowiednich zakresów.

#### Logowanie i klucze

- Po 5 błędnych hasłach do jednego loginu albo 30 z jednego adresu w 5 minut kolejne próby dostają 429 (`auth.lockout`). Tak samo błędne klucze API z jednego adresu.
- Ciasteczko sesji ma `HttpOnly`, `SameSite=Strict` i `Secure` dla połączeń HTTPS. Żądania zmieniające dane z ciasteczkiem muszą mieć ten sam `Origin` co strona.
- Bez `auth.session_secret` (min. 16 znaków) powstaje losowy sekret do restartu, więc sesje web wygasają po każdym restarcie. Ustaw `MPAGR_SESSION_SECRET`.
- W polu `key` wartość 64 znaków hex jest traktowana jak skrót SHA-256. Klucz jawny podawaj dłuższy lub krótszy niż 64 znaki, a skrót w polu `sha256`.
- Za nginx ustaw `api.trusted_proxies` na adres serwera, z którego nginx łączy się z MPAGR. Dopiero wtedy limity prób i dziennik pokazują prawdziwy adres klienta, a nie adres nginx.

Ręczne odświeżanie (`/diag/refresh`, `/refresh`, `/poll` i przycisk „Odczytaj z routerów”) jest dostępne w sesji web tylko dla lokalnego konta z rolą `admin` (`auth.local_users`). Klucze API z zakresem `terminate` działają jak dotąd.

### 5.4 Konta lokalne awaryjne

```bash
cd /opt/mpagr
.venv/bin/python -m application.auth --hash 'MojeHaslo'
.venv/bin/python -m application.auth --check-local admin 'MojeHaslo'
```

```json
"local_users": [
  { "user": "admin", "password_sha256": "<64 hex>", "role": "admin", "team": "ops" }
]
```

### 5.5 Klucze API

Klucze są niezależne od PAM - wystarczy nagłówek `X-API-Key`. Każdy ma własną rolę, zespół i opis.

```bash
openssl rand -hex 24
.venv/bin/python -m application.auth --hash '<klucz>'
```

```json
"api": {
  "keys": [
    { "id": "noc-automat", "key": "${MPAGR_KEY_NOC}", "team": "noc",
      "role": "operator", "description": "automat NOC", "enabled": true },
    { "id": "monitoring", "sha256": "${MPAGR_KEY_MON_SHA256}", "team": "monitoring",
      "role": "readonly", "description": "Grafana", "enabled": true }
  ]
}
```

Test klucza:

```bash
curl -s -H "X-API-Key: $MPAGR_KEY_NOC" http://127.0.0.1:8088/me | jq
```

---

## 6. Uruchamianie procesu

### 6.1 Podkomendy `main.py`

| Komenda | Działanie |
|---|---|
| `run` | proces główny: API + `/ui` + SSH + `PPPoE_WATCH` + `JOBS` + pętla statusu |
| `run --no-api` | bez API i web |
| `run --no-ssh` | bez serwera SSH |
| `api` | tylko API |
| `web` | wypisuje adres UI i trzyma API |
| `ssh` | tylko serwer SSH (blokuje terminal) |
| `shell [--plain]` | konsola lokalna (wymaga TTY) |
| `worker` | tylko worker kolejki zadań |
| `poll` | jeden cykl porównania, wynik w JSON |
| `status` | status w JSON (Redis, DB, routery, cache, wątki) |
| `coa LOGIN [DOWN UP]` | CoA na żądanie |
| `dis LOGIN` | Disconnect na żądanie |
| `version` | wersja |

`--config /ścieżka/config.json` działa dla każdej podkomendy.

### 6.2 Sterowanie usługą

```bash
sudo systemctl start mpagr
sudo systemctl stop mpagr
sudo systemctl restart mpagr
sudo systemctl status mpagr
journalctl -u mpagr -f
tail -f /var/log/mpagr/mpagr.log
```

### 6.3 Tryb serwisowy (blokada akcji)

```bash
curl -s -X POST -H "X-API-Key: $KEY" \
  "http://127.0.0.1:8088/mem/blocked?value=true"
curl -s -X POST -H "X-API-Key: $KEY" \
  "http://127.0.0.1:8088/mem/blocked?value=false"
```

### 6.4 Logi

| Miejsce | Zawartość |
|---|---|
| `/var/log/mpagr/mpagr.log` | pełny log, rotacja wg `log.max_bytes` i `log.backups` |
| `journalctl -u mpagr` | stdout procesu |
| `GET /log?limit=200` | ostatnie linie z pamięci |
| `GET /actions` | historia akcji CoA/Disconnect/Terminate |

Poziomy: `0`, `1`, `2`, `i`, `iv`, `1v`, `2v`, `p0`-`p3`, `e1`-`e3`, `err`, `x1`. Poziomy z literą `v` są widoczne tylko przy `"verbose": true`.

---

## 7. Konsola shell i SSH

### 7.1 Uruchomienie

```bash
# lokalnie (wymaga TTY)
cd /opt/mpagr && .venv/bin/python main.py shell

# zdalnie (port z ssh.port, domyslnie 55200)
ssh -p 55200 -l pkielech mpagr-host
ssh -p 55200 -l pkielech mpagr-host "pppoe stats"
```

Logowanie: konta systemowe (PAM) lub `auth.local_users`. Pasek dolny pokazuje sesje, wiek cache, liczbę zadań i ostatni cykl. `↑↓` historia, `Tab` dopełnianie, `Ctrl-R` szukanie, `exit` wyjście.

### 7.2 Komendy

| Komenda | Opis |
|---|---|
| `help` | lista komend |
| `status` | stan procesu, cache, DB, wątków |
| `whoami` | zalogowany użytkownik, rola, zespół |
| `router` | routery z konfiguracji (typ, grupa, tryb) |
| `refresh [router]` | wymuszony odczyt sesji z routerów |
| `pppoe stats` | statystyki: sesje, uptime, Top RX/TX, akcje |
| `pppoe show <pole> <fraza> [router]` | szukanie sesji |
| `pppoe show all [router]` | wszystkie sesje z cache |
| `pppoe terminate <pole> <fraza> [router] [--ssh] [--force]` | rozłączenie |
| `client show <ip|login> [--days N] [--raw]` | diagnostyka klienta |
| `client history <ip|login> [--days N] [--limit N] [--active]` | historia RADIUS |
| `client nat444 <ip\|login> [--days N] [--active]` | NAT444: publiczne IP i porty |
| `client timeline <ip|login> [--days N]` | oś czasu |
| `actions [N]` | lista akcji |
| `action <id>` | szczegóły akcji |
| `log [N]` | ostatnie linie logu |
| `history [N]`, `!N`, `!!` | historia poleceń |
| `clear`, `exit` | wyczyść ekran, wyjście |

Pola dla `pppoe show` i `pppoe terminate`: `ip`, `login`, `username`, `client`, `ip6`, `pd`, `if`, `mac`, `band`, `state`, `all`.

Przykłady:

```
mpagr> pppoe stats
mpagr> pppoe show ip 10.30.0.
mpagr> pppoe show login h3ctest
mpagr> pppoe terminate login h3ctest@multiplay.pl --ssh
mpagr> client show 10.30.0.24 --raw
mpagr> client timeline h3ctest@multiplay.pl --days 30
```

---

## 8. Źródła danych z routerów

### 8.1 Schemat odczytu NE8000

1. Po starcie procesu sesje są czytane po SSH, interfejs po interfejsie. Równoległe pobranie całej tabeli za bardzo obciąża router.
2. Po zakończeniu odczytu SSH startuje wątek gNMI i od tej chwili dane pochodzą z telemetrii.
3. Do czasu pierwszej próbki gNMI używana jest migawka SSH.
4. Jeśli próbka gNMI wygaśnie (brak udanego odczytu), aplikacja wraca do odczytu SSH (`access_source: "auto"`).

### Klienci IPoE

Sesje IPoE (DHCP) to loginy `MAC@domena`, np. `0200:0000:0001@example-ipoe`. Z telemetrii gNMI przychodzą razem z PPPoE. Przy odczycie SSH po interfejsach MPAGR dodatkowo wykonuje `display access-user user-type dhcp brief` i czyta wskazane tam interfejsy, także inne niż Virtual-Ethernet. Odczyt IPoE po SSH można wyłączyć dla routera: `router.<NAZWA>.ipoe: false`.

Domyślnie dla IPoE nie są wykonywane żadne automatyczne akcje (CoA, rozłączenie, także przy `orphan_policy=terminate`). `pppoe.ipoe_actions: true` włącza porównywanie ich z bazą jak sesji PPPoE. Rozłączenie ręczne działa dla obu typów.

Konsola web oznacza te sesje znacznikiem „IPoE” i pozwala zawęzić listę przełącznikiem Wszystkie / PPPoE / IPoE. API: parametr `type` (`all`, `pppoe`, `ipoe`) w `/diag/sessions` i `/sessions`; metryka `mpagr_sessions_by_type`. Konsola shell: `pppoe show type ipoe`, `pppoe show group <nazwa>`.

API dla klientów IPoE działa tak samo jak dla PPPoE: jako `login` lub `{ident}` podaje się `MAC@domena` (wielkość liter nie ma znaczenia) albo adres IP. Dotyczy to `/sessions`, `/diag/sessions`, `/diag/client`, `/diag/history`, `/diag/timeline`, `/nat444`, `/disconnect`, `/coa` i `/diag/terminate`. `/coa` dla IPoE wymaga obu wartości `down` i `up` (kbit/s), bo router nie podaje prędkości tych sesji. CoA i Disconnect-Request zawierają `User-Name` i `Acct-Session-Id` sesji.

```bash
curl -s -X POST -H "X-API-Key: $KEY" -H "Content-Type: application/json" "$URL/coa" \
  -d '{"login":"0200:0000:0001@example-ipoe","down":102400,"up":20480,"wait":true}'
curl -s -X POST -H "X-API-Key: $KEY" -H "Content-Type: application/json" "$URL/disconnect" \
  -d '{"login":"0200:0000:0001@example-ipoe","wait":true}'
```

### Opisy interfejsów

Po starcie usługi MPAGR jednorazowo czyta z każdego routera NE8000 `display interface description Virtual-Ethernet full-name` oraz to samo dla `Eth-Trunk` i trzyma opisy w pamięci. Służą do podpowiedzi i wyszukiwania w widoku Sesje. Po błędzie odczyt jest ponawiany co 5 minut, najwyżej 12 razy. Zmienione opisy wczytuje restart usługi. Dla accel-ppp interfejsem jest VLAN sesji (`inbound-if`).

`access_source`: `auto` (opisany wyżej schemat), `telemetry` / `gnmi` (tylko telemetria, bez powrotu do SSH), `ssh` (tylko SSH). Domyślnie wartość `fetch_mode`, czyli `auto`.

Czas próbki:

- `gnmi.sample_interval` to przerwa **po** zakończeniu odczytu. Jeśli odczyt trwa około 450 s, a przerwa wynosi 600 s, pełny cykl trwa około 1050 s.
- Próbka wygasa po czasie `max(2,5 x sample_interval, access_telemetry_max_age, 120 s)`.
- `access_telemetry_max_age` ustaw powyżej długości pełnego cyklu (przykład: 1500). Dla próbek gNMI obowiązuje nie mniej niż 2,5 x `sample_interval`; dla migawki SSH używanej przed pierwszą próbką obowiązuje sam `access_telemetry_max_age`, więc musi być dłuższy niż pierwszy odczyt gNMI.

Akcje CoA/Disconnect są wykonywane raz na dany odczyt. Kolejna akcja dla tej samej sesji wymaga nowych danych z routera. Po udanym Disconnect sesja znika z listy.

### 8.2 SSH (NE8000)

```
display access-user interface <interfejs> verbose nop
display access-user username <login> verbose nop
```

Fragment odpowiedzi (dane zanonimizowane):

```
[~AGR1-H0000000000000000000AAAAAA]display access-user username klient001_AbCd@example.net verbose  nop 
  -------------------------------------------------------------------
Basic:
  User access index             : 21515
  State                         : Used
  User name                     : klient001_AbCd@example.net
  Domain name                   : radius-ppp
  User backup state             : No
  RUI user state                : -
  User access interface         : Virtual-Ethernet0/1/2.100
  User access PeVlan/CeVlan     : 100/200
  User access slot              : 0
  User MAC                      : 0200-0000-0001
  User IP address               : 10.0.0.66(Radius)
  User IP netmask               : 255.255.255.255
  User gateway address          : 203.0.113.1
  User Primary-DNS              : 203.0.113.53
  User Secondary-DNS            : 198.51.100.53
  User IPv6 InterfaceID         : 0000-00FF-FE00-0001
  User IPv6 linkLocal address   : FE80::0000:00FF:FE00:0001
  User IPv6 NDRA Prefix         : 2001:DB8:0:1::/64(Radius)
  User IPv6 PD Prefix           : 2001:DB8:0:2::/64(Radius)
  IPv6 DUID                     : 00030001020000000001
  User IPv6 Primary-DNS         : 2001:DB8:FFFF::1
  User IPv6 Secondary-DNS       : 2001:DB8:FFFF::2
  User Authen IP Type           : ipv4/ipv6/ipv6-pd
  User Basic IP Type            : -/-/-
  IPv6 address assignment protocol : NDRA
  IPv6 configuration information allocation protocol : DHCPv6
  IPv6 address assignment mode    : -
```

### 8.3 gNMI (NE8000)

Tryb `columns`: aplikacja wywołuje `gnmic get` osobno dla każdej kolumny tabeli
`huawei-bras-user-manage:bras-user-manage/access-tables/access-table` i skleja wynik po `access-index`.

- `gnmi.columns` zastępuje domyślną listę kolumn (bez wpisu używana jest lista wbudowana).
- `columns_qos: true` dodaje limity CIR/PIR, `columns_flow: true` dodaje liczniki bajtów i pakietów.
- Prędkości chwilowe wymagają kolumn `ip4-acct-up-flw`, `ip4-acct-dn-flw`, `ip6-acct-up-flw`, `ip6-acct-dn-flw` z `access-user-aaa-info` (są w przykładowym configu).
- Liczniki są czytane osobnymi zapytaniami (16 kolumn). Odczyt całej grupy `access-user-flow-statistic-info` mocno obciąża router, więc trzeba go włączyć jawnie (`columns_flow_group: true`, także per router w `gnmi.routers.<NAZWA>`). Słowa `-hi` i `-lo` są wtedy czytane w różnych chwilach, więc przy przepełnieniu młodszego słowa licznik może jednorazowo skoczyć o 4 GB.
- Kolumny `cpe-ipv6` i `cpe-ipv6-pd` mówią, czy klient korzysta z przydzielonego IPv6 (`columns_ipv6_state`, domyślnie true). Ich brak nie odrzuca odczytu.
- Zwolniony prefiks (SSH: `Released`; gNMI: PD z maską `/0` albo `cpe-ipv6` = `no`) nie jest traktowany jako adresacja klienta. Nie powoduje rozłączenia, także gdy różni się od bazy.
- Router potrafi zwrócić tylko część kolumny bez błędu. Kolumna z liczbą wpisów poniżej `columns_min_ratio` (0,95) największej kolumny jest czytana ponownie (`columns_retries`, domyślnie 1).
- Błąd lub niepełna kolumna wymagana (login, adres IP, identyfikator sesji, typ dostępu, QoS, liczniki) odrzuca cały odczyt. Do następnego udanego odczytu zostają poprzednie dane.

Odczyt SSH odbywa się po interfejsach. Pełną tabelę jednym poleceniem czyta tylko jawne `ssh_fetch_mode: "bulk"`; nie zalecamy tego na NE8000.

Fragment rekordu (dane zanonimizowane):

```json
{
  "access-index": 21515,
  "access-interface": "Virtual-Ethernet0/1/2.100",
  "access-user-basic-info": {
    "access-user-name": "klient001_AbCd@example.net",
    "access-ipaddress": "10.0.0.66",
    "access-mac-address": "0200-0000-0001",
    "ipv6-pd-addr-prefix": "2001:DB8:0:2::/64"
  },
  "access-user-aaa-info": {
    "acct-session-id": "AGR1-H0000000000000000000AAAAAA",
    "acc-onlinetime": "546:55:32",
    "ip4-acct-up-flw": 0,
    "ip4-acct-dn-flw": 0
  },
  "access-user-acl-qos-info": {
    "user-qos-outbound-info": {
      "sq-cir": "64",
      "sq-pir": "64"
    }
  }
}
```

### 8.4 accel-ppp (telnet)

```
accel-cmd show sessions ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,rate-limit,state,rx-bytes-raw,tx-bytes-raw,rx-pkts,tx-pkts,uptime-raw
```

```
 ifname  | inbound-if | username               |    calling-sid    |       ip        |                     ip6                    |          ip6-dp          |  rate-limit   | state  | rx-bytes-raw | tx-bytes-raw  |  rx-pkts  |   tx-pkts  | uptime-raw 
---------+------------+------------------------+-------------------+-----------------+--------------------------------------------+--------------------------+---------------+--------+--------------+---------------+-----------+------------+------------
 ppp240  | vlan118    | klient001@example.net  | 02:00:00:00:00:01 | 10.0.1.1        | 2001:db8:101::1/64                         | 2001:db8:201::/64        | 358400/35840  | active | 71257909140  | 1654503771110 | 256022767 | 1377879462 | 7538875    
 ppp253  | vlan118    | klient002@example.net  | 02:00:00:00:00:02 | 10.0.1.2        | 2001:db8:102::1/64                         | 2001:db8:202::/64        | 102400/10240  | active | 10155980246  | 116751393403  | 24783288  | 87163818   | 7538873    
 ppp280  | vlan118    | klient003@example.net  | 02:00:00:00:00:03 | 10.0.1.3        | 2001:db8:103::1/64                         | 2001:db8:203::/64        | 358400/35840  | active | 32751876576  | 351922444079  | 64724644  | 294428707  | 7538867
```

Kolumna `rate-limit` ma postać `download/upload` w kb/s.

### 8.5 Kierunki ruchu

W aplikacji (cache, historia, GUI, metryki) kierunki są liczone od strony klienta: **RX = pobieranie, TX = wysyłanie**.

| Źródło | Pobieranie (RX) | Wysyłanie (TX) |
|---|---|---|
| NE8000 liczniki | `Down bytes`, `ip*-flw-dn-*` | `Up bytes`, `ip*-flw-up-*` |
| NE8000 prędkości | `outbound`, `ip*-acct-dn-flw` | `inbound`, `ip*-acct-up-flw` |
| accel-ppp (liczy od strony serwera) | `tx-bytes` | `rx-bytes` |
| RADIUS `radacct` | `acctoutputoctets` | `acctinputoctets` |

Próbki accel zapisane w `session_history` przed wersją 1.3 mają RX i TX zamienione.

---

## 9. Metody rozłączania

| Router | `method` | Realizacja |
|---|---|---|
| accel-ppp | `telnet` | jedno logowanie TCP do CLI, `terminate if <iface>` |
| NE8000 | `radius` | Disconnect-Request (UDP 3799) |
| NE8000 | `ssh` | `system-view` -> `aaa` -> `cut access-user username X all` -> `return` |
| dowolny | `auto` (domyślne) | accel -> telnet, NE8000 -> ssh |

`auto` jest domyślne w CLI, API i webie. `radius` dla accel jest ignorowane - accel nie obsługuje CoA/Disconnect, więc pakiet UDP kończy się timeoutem.

### 9.1 Tryb `monitor` i `enforce`

| Tryb | Odczyt sesji | Akcje |
|---|---|---|
| `monitor` | tak, co `monitor_interval` (domyślnie 300 s) | nie - wynik ma status `reported` |
| `enforce` | co `watch_interval` | tak |

Włączanie rozłączania dla jednego soft-routera:

```json
"accel": {
  "overrides": { "agr30": { "mode": "enforce" } }
}
```

Nie włączaj `enforce` dla wszystkich soft-routerów jednocześnie. Zacznij od jednego i sprawdź `GET /actions`.

---

## 10. Konfiguracja - referencja parametrów

Plik: `/etc/mpagr/data/config.json` (ścieżka wskazywana przez `MPAGR_CONFIG`). Kompletny przykład: `deploy/config.example.json`.

Każda wartość tekstowa może używać interpolacji `${ZMIENNA}` lub `${ZMIENNA:-domyslna}`. Brak zmiennej bez wartości domyślnej daje pusty string.

Oznaczenia: **A** = aktywne, **R** = bez wpływu na działanie, **D** = przestarzałe. Pełna lista zbędnych kluczy: rozdział 16.

### 10.1 Parametry główne

| Parametr | Typ | Domyslnie | St. | Opis |
|---|---|---|---|---|
| `verbose` | bool | true | A | logi szczegółowe i raport `ignored` w cyklu |
| `sleep_time` | int | 90 | A | interwał pętli statusu [s] |
| `compare_blocked_time` | int | 25 | R | nieodczytywany |
| `dry_run` | bool | false | A | true = akcje tylko raportowane |

### 10.2 `redis`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `host` | 127.0.0.1 | adres |
| `port` | 6379 | port |
| `db` | 0 | numer bazy |
| `password` | null | hasło |
| `prefix` | mpagr | prefiks kluczy |
| `socket_timeout` | 5 | timeout operacji |
| `socket_connect_timeout` | 5 | timeout połączenia |
| `health_check_interval` | 30 | kontrola połączenia [s] |
| `retries`, `retry_backoff` | - | ponawianie operacji |
| `loading_retries`, `loading_wait` | - | oczekiwanie, gdy Redis ładuje dane |
| `restart_cmd` | null | komenda restartu przy awarii |

### 10.3 `log`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `dir` | log | katalog logów (względny = od katalogu aplikacji) |
| `file` | mpagr.log | nazwa pliku |
| `level` | INFO | DEBUG, INFO, WARNING, ERROR |
| `console` | true | log na stdout (systemd: false) |
| `colors` | true | kolory ANSI tylko na TTY |
| `max_bytes` | 10485760 | rozmiar przed rotacją |
| `backups` | 5 | liczba plików rotacji |
| `keep_recent` | 1000 | linie w pamięci dla `GET /log` |
| `target_width` | 14 | szerokość kolumny target |

### 10.4 `api`

| Parametr | Domyslnie | St. | Opis |
|---|---|---|---|
| `enable` | true | A | API razem z `/ui` |
| `host` | 127.0.0.1 | A | adres nasłuchu |
| `port` | 8088 | A | port API i konsoli web |
| `ui_port` | - | R | tylko wyświetlany przez `main.py web`; UI działa na `api.port` |
| `token` | null | R | nieodczytywany, użyj `api.keys[]` |
| `keys[]` | [] | A | lista kluczy API |
| `tls.enabled` | false | A | HTTPS |
| `tls.certfile` | - | A | certyfikat PEM |
| `tls.keyfile` | - | A | klucz prywatny |
| `trusted_proxies[]` | ["127.0.0.1"] | A | adresy proxy (nginx), którym wolno podawać adres klienta w `X-Forwarded-For` |

Pola `api.keys[]`: `id`, `key`, `sha256`, `description`, `team`, `role`, `scopes`, `enabled`.

### 10.5 `auth`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | true | false = brak uwierzytelniania (tylko lab) |
| `mode` | pam | pam, chain, local, tacacs, both, auto |
| `fallback_local` | true | po błędzie PAM/TACACS próbuj kont lokalnych |
| `fallback_on_deny` | false | lokalne także po jawnej odmowie TACACS |
| `group` | null | grupa do TACACS i jako team |
| `session_secret` | - | sekret HMAC ciasteczka |
| `session_ttl` | 43200 | czas sesji web [s] |
| `cookie` | mpagr_sid | nazwa ciasteczka |
| `cookie_secure` | null | null = automatycznie (Secure przy HTTPS), true/false wymusza |
| `lockout` | 5 / 30 / 300 s | `max_user`, `max_ip`, `max_key_ip`, `window`: limity błędnych prób |

`auth.pam`: `enabled`, `isolated` (domyślnie true - weryfikacja w subprocesie), `isolated_timeout`, `service`, `services[]`, `role_map`, `default_role`, `deny_users[]`, `require_group`.

`auth.local_users[]`: `user`, `password`, `password_sha256`, `role`, `team`, `scopes`, `enabled`, `description`.

### 10.6 `ssh`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | true | start razem z procesem |
| `host` | 0.0.0.0 | adres |
| `port` | 55200 | port konsoli |
| `host_key` | - | klucz hosta |
| `banner` | - | tekst powitalny |
| `allow_exec` | true | `ssh host "komenda"` |
| `max_sessions` | 10 | limit sesji |
| `status_bar` | true | pasek na dole |

### 10.7 `shell`

`history`, `vi_mode`, `clear`, `width` (0 = szerokość terminala).

### 10.8 `router.<NAZWA>`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `type` | huawei | huawei (SSH) lub accel (telnet) |
| `host`, `port` | - | adres i port |
| `username`, `password`, `key_file` | - | dane logowania |
| `timeout`, `command_timeout` | 30, 300 | timeouty [s] |
| `group` | default | etykieta grupy |
| `mode` | enforce | enforce lub monitor |
| `radius_nas` | - | adres NAS dla CoA/Disconnect (aliasy: `nas_ip`, `nas`, `coa_nas`, `radius_host`, `nasipaddress`) |
| `access_source` | `fetch_mode` | auto, telemetry, gnmi, ssh (rozdział 8.1) |
| `access_telemetry_max_age` | 900 | maksymalny wiek danych [s] |
| `ssh_fetch_mode` | interface | interface, cid lub bulk (cała tabela); alias: `access_mode` |
| `cid_workers`, `cid_batch_size`, `cid_batch_timeout` | 1, 1, 30 | odczyt SSH kolejką poleceń |
| `cid_log_every`, `cid_source`, `cid_filter_type` | 500, pppoe, pppoe | parametry odczytu po CID |
| `poll_interval` | 0 | własny interwał (0 = każdy cykl) |
| `terminate.enter` | system-view, aaa | wejście przed rozłączeniem |
| `terminate.command` | cut access-user username {username} all | komenda |
| `terminate.leave` | return | wyjście |

### 10.9 `accel`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | false | pula soft-routerów |
| `port` | 55200 | domyślny port CLI |
| `ports` | [55200, 2001] | porty próbowane po kolei |
| `host_template` | 172.31.8.%s | szablon adresu |
| `username`, `password` | null | dane CLI |
| `timeout`, `command_timeout` | 10, 60 | timeouty |
| `mode` | monitor | tryb domyślny |
| `monitor_interval` | 300 | interwał odczytu w monitor |
| `terminate_prefer` | ifname | ifname lub username |
| `max_batch` | 5000 | limit sesji w jednym terminate |
| `groups` | knu, opo | grupa -> numery routerów |
| `overrides` | {} | ustawienia per router |

### 10.10 `pppoe`

| Parametr | Domyslnie | St. | Opis |
|---|---|---|---|
| `source` | router | R | wartość odczytywana, ale bez wpływu na wybór źródła |
| `watch_interval` | null | A | interwał cyklu (null = sleep_time/4, min 10 s) |
| `min_uptime` | 300 | A | min. uptime dla disconnectu |
| `coa_min_uptime` | 0 | A | min. uptime dla CoA |
| `action_cooldown` | 600 | A | blokada powtórki akcji dla IP [s] |
| `orphan_policy` | report | A | report, terminate, ignore |
| `cache_raw` | true | A | pełne parametry w cache |
| `raw_exclude` | [User password, User account ID] | A | pola pomijane |
| `reconnect_on` | pppoe_ip6, pppoe_ip6_dp, username | A | zmiana -> disconnect |
| `sources` | isas, mms, wwnet, test, deny | A | źródła stanu oczekiwanego |
| `ipoe_actions` | false | A | automatyczne CoA i rozłączenia także dla IPoE |
| `missing_guard` | enabled, max_actions 25, max_ratio 0.3 | A | ochrona przed masowym disconnect |
| `queues.max_per_loop` | 100 | A | limit akcji w cyklu |
| `disconnect.method` | auto | A | auto, telnet, ssh, radius |
| `disconnect.pause_ms` | 100 | A | przerwa między kolejnymi rozłączeniami w serii (ms) |
| `actions_via_queue` | false | R | nieodczytywany |
| `disconnect_missing` | - | D | zastąpione przez orphan_policy |
| `allow_router_terminate`, `terminate_command` | - | R | nieużywane |

`pppoe.history` (odczyt historii w diagnostyce): `enabled`, `max_samples` (5000). Zapis historii konfiguruje sekcja `history_db` (rozdział 10.14).

`pppoe.diagnostics`: `nat444_days`, `timeline_days`, `timeline_fallback_days`, `history_limit`, `max_targets`, `action_limit`, `offline_log` (debug lub off).

Klucze konsoli web: `sessions_limit` (50) - ile sesji pokazuje lista, `sessions_sort` (`uptime`; także `login`, `ip`, `router`, `band`, `client_id`), `sessions_direction` (`asc`; dla `uptime` oznacza od najnowszych), `stats_cache_seconds` (30) - statystyki są liczone najwyżej raz na tyle sekund, a nieco starszy wynik jest pokazywany od razu i przeliczany w tle; `0` wyłącza pamięć.

Lista sesji w konsoli web jest dzielona na strony po `sessions_limit` (lub wartość wybraną w polu "pokaż"). Kliknięcie nagłówka kolumny sortuje wszystkie znalezione sesje, ponowne kliknięcie odwraca kierunek; sesje bez wartości są na końcu. API `/diag/sessions` przyjmuje `page` i zwraca `page`, `pages` oraz `offset`; sortować można po `login`, `ip`, `pppoe_ip6`, `pppoe_ip6_dp`, `user_group`, `iface`, `band`, `uptime`, `router`, `client_id`, `state`. API `/diag/client` dla aktywnej sesji zwraca dodatkowo `cards` - te same dane w postaci liczbowej, z której konsola buduje kartę klienta.

### 10.11 `radius`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `secret` | - | shared secret |
| `dictionary` | data/dictionary | słownik atrybutów |
| `timeout`, `retries` | 30, 2 | UDP |
| `coaport` | 3799 | port CoA/Disconnect |
| `radacct_days` | 60 | okno historii radacct |
| `session_cache_ttl` | 120 | cache sesji RADIUS dla loginu |
| `active_session_days` | 30 | okno szukania aktywnej sesji |
| `nas_fallback` | true | NAS z configu, gdy brak w radacct |
| `coa_attributes` | Huawei-* | mapowanie prędkości |

### `deny`

| Parametr | Domyslnie | Opis |
|---|---|---|
| `network` | 192.168.120.0/23 | pula adresów dla ręcznych blokad |
| `speed` | 64/64 | prędkość wpisywana do `deny_pppoe` |

### `viewer` (podstrona /logowania)

| Parametr | Domyslnie | Opis |
|---|---|---|
| `enabled` | false | włącza podstronę `/logowania` |
| `session_minutes` | 480 | czas ważności sesji |
| `access_log` | dostepy-logowania.log | dziennik dostępów w katalogu `log.dir` |
| `ldap.url` | - | `ldap://` albo `ldaps://` z portem |
| `ldap.base_dn` | - | gałąź z kontami |
| `ldap.bind_dn`, `ldap.bind_password` | - | konto do przeszukiwania katalogu; podawaj przez `MPAGR_LDAP_BIND_DN` i `MPAGR_LDAP_BIND_PASSWORD` |
| `ldap.user_attribute` | sAMAccountName | atrybut z loginem |
| `ldap.user_filter` | osoby i użytkownicy AD | dodatkowy filtr kont |
| `ldap.require_groups` | [] | pełne DN grup; wystarczy jedna; pusta lista wpuszcza każde konto spełniające filtr |
| `ldap.nested_groups` | true | uwzględnia członkostwo przez grupy zagnieżdżone (Active Directory) |
| `ldap.start_tls`, `ldap.ca_file` | false, - | szyfrowanie połączenia `ldap://` i certyfikat CA |
| `ldap.timeout` | 5 | limit czasu w sekundach |

Potrzebna jest biblioteka `ldap3` (`pip install -r requirements.txt` w venv MPAGR).

### 10.12 Pozostałe sekcje

`nat444`: `default_days` (7), `max_rows` (500); `database` i `table` są zarezerwowane (nazwa zaszyta w zapytaniu).

`safety.allow_router_cut` (domyślnie false): blokuje masowe rozłączenie całego routera w API (403) i ukrywa je w UI.

`tacacs`: TACACS+ nie jest używany w tej instalacji (rozdział 16).

`mysql.*` i `pgsql.isas`: `driver`, `host`, `port`, `user`, `password`, `database`, `collation`, `charset`, `connect_timeout`, a dla PgSQL `dsn`.

### 10.13 `gnmi`

| Parametr | Domyślnie | Opis |
|---|---|---|
| `enabled` | false | włącza odczyt telemetryczny |
| `binary` | /usr/local/bin/gnmic | ścieżka do gnmic |
| `username`, `password` | - | konto na routerze |
| `password_via_env` | true | hasło przekazywane w zmiennej środowiskowej, nie w argumentach |
| `encoding` | json | kodowanie |
| `mode` | columns | columns (cykliczny `get` po kolumnach) lub subskrypcja |
| `sample_interval` | 300s | przerwa między odczytami |
| `columns_ipv6_state` | true | odczyt `cpe-ipv6` i `cpe-ipv6-pd` |
| `columns_flow_group` | false | odczyt liczników jedną grupą |
| `columns_min_ratio`, `columns_retries` | 0.95, 1 | kontrola kompletności kolumn |
| `columns`, `columns_qos`, `columns_flow` | lista wbudowana, true, true | zakres odczytu |
| `columns_timeout` | 120s | limit pojedynczego `gnmic get` |
| `subprocess_timeout`, `preflight_timeout` | 240, 20 | limity procesu i testu połączenia [s] |
| `tls.enabled`, `tls.skip_verify` | false, true | TLS |
| `routers.<NAZWA>` | - | `host`, `port` (57400); nazwa jak w sekcji `router` |

Parametry z poziomu `gnmi` można nadpisać w `gnmi.routers.<NAZWA>`.

### 10.14 `history_db` i `metrics`

`history_db`: `enabled` (true), `database` (agry; **nazwa wpisu w `mysql.*`**, a nie bazy), `table` (session_history), `flush_seconds` (60), `retention_days` (30), `prune_every` (3600). Odczyt i zapis korzystają z tych samych ustawień.

`metrics` (endpoint `GET /metrics` dla Prometheusa): `enabled` (true), `open` (false), `prefix` (mpagr), `per_login` (true), `include_ip`, `include_kind`, `include_counters` (false). Przy `open: true` endpoint jest dostępny bez klucza i zawiera loginy, dlatego ogranicz dostęp firewallem (przy starcie w logu pojawia się ostrzeżenie). Domyślnie `open: false`: wymagany jest klucz z zakresem `read` (`X-API-Key` lub `Authorization: Bearer`). Szczegóły i dashboard: `docs/GRAFANA.md`.

### 10.15 `grafana`

Proxy `/grafana` (wbudowane w API): `enabled`, `public_path`, `upstream`, `upstream_subpath`, `tls_verify`, `ca_file`, `timeout`, `auth.mode` (none, basic, bearer). Rola z samym `read` może tylko czytać (GET oraz zapytania paneli); pozostałe operacje wymagają `admin`. Zapytania paneli wykonuje konto proxy, dlatego powinno mieć w Grafanie rolę Viewer. Panele w karcie klienta: `url`, `api_key`, `org_id`, `dashboard_uid`, `dashboard_slug`, `datasource_uid`, `default_range`, `refresh`, `ranges`, `panels[]` (`id`, `title`, `width`, `height`).

---

## 11. Diagnostyka i typowe błędy

| Objaw | Przyczyna | Rozwiązanie |
|---|---|---|
| `timeout: brak odpowiedzi NAS (CoA/Disconnect UDP 3799)` | wybrano RADIUS dla sesji accel albo NAS nie odpowiada | sprawdź `router_kind`; accel -> telnet, NE8000 -> firewall i `radius-server coa-port` |
| `Unrecognized command found at '^'` przy `cut access-user` | brak wejścia w `system-view` i `aaa` | ustaw `router.<NAZWA>.terminate.enter` |
| `MySQL Connection not available` | zerwane połączenie (idle timeout) | auto-reconnect w `DBConn`; sprawdź `db` w `/health` |
| `free(): invalid pointer` lub exit 134 | dialog PAM alokowany pamięcią Pythona | `auth.pam.isolated: true` (domyślnie) |
| PAM `AUTHINFO_UNAVAIL` | brak dostępu do `/etc/shadow` | `SupplementaryGroups=shadow` + `CAP_DAC_OVERRIDE` |
| PAM `OPEN_ERR (brak /etc/pam.d/<usluga>)` | brak pliku PAM | `cp deploy/pam.d-mpagr /etc/pam.d/mpagr` |
| dane NE8000 nie odświeżają się po pierwszym odczycie | brak udanych próbek gNMI | szukaj w logu `gNMI` i `kolumny:`; sprawdź `gnmi.routers`, hasło i `gnmic` |
| po pewnym czasie ponowny odczyt SSH | próbka gNMI wygasła | zwiększ `access_telemetry_max_age`, sprawdź czas cyklu |
| brak prędkości i liczników | `columns_flow: false` lub brak kolumn `*-acct-*-flw` | uzupełnij `gnmi.columns` |
| sesje accel znikają z cache | router pominięty przez `poll_interval` bez podstawienia | `RouterPool._last` trzyma migawkę; sprawdź `/diag/refresh` |

### 11.1 Ignorowane różnice

`GET /diff` zwraca w `ignored_stats` liczbę pominiętych sesji według routera, różniących się pól i powodu, a w `ignored` (pierwsze 200) wartości z routera i z bazy. Brak IPv6 lub PD na routerze przy wpisie w bazie jest akceptowany.

```bash
curl -s -H "X-API-Key: $KEY" $URL/diff | jq '.ignored_stats, .ignored[:10]'
```

### 11.2 Oznaczenia w web

| Oznaczenie | Znaczenie |
|---|---|
| czerwony wiersz, `BLOKADA` | prędkość blokady na routerze, grupa `pppoe-deny` albo blokada w bazie |
| czerwony wiersz, `BLOKADA (router X)` | blokada w bazie, router nadal daje prędkość X |
| szare `brak IPv6`, `brak IPv6 PD` | prefiksu nie ma ani na routerze, ani w bazie |
| niebieskie `IPv6 nieużywany`, `IPv6 PD nieużywany` | baza ma prefiks, klient go nie używa (akceptowane) |
| czerwone `IPv6 inny niż w bazie` | klient używa innego prefiksu niż w bazie |

Profile blokady: `pppoe.block_profiles` (domyślnie 64/64 i 32/32). Grupy blokad: `pppoe.block_groups` (domyślnie `pppoe-deny`). Oznaczenia są na liście sesji (w konsoli shell w kolumnie `uwagi`), w karcie klienta i w statystykach (Top 10, lista „Klienci w blokadzie”). Klient bez aktywnej sesji ma w karcie czerwony pasek `OFFLINE`, a sesja bez limitu czasu (4294967295 s) pokazuje „brak limitu”.

Okna czasowe `dni` obejmują wszystko, co w tym czasie trwało: sesje radacct i wpisy NAT444 nadal aktywne oraz zakończone w oknie, także rozpoczęte wcześniej. W karcie klienta, gdy sesja jest starsza niż wybrana liczba dni, radacct i NAT444 są pobierane od chwili zalogowania (minus 5 minut). Oś czasu pokazuje wybrane okno, a odcinki zachowują rzeczywisty początek. NAT444 można wyszukać po adresie IP klienta albo po loginie; przy loginie z adresu brane są tylko wpisy jego sesji. Puste wpisy `nat444log` (bez `NATPublicAddress`) są pomijane.

Rozłączenia zbiorcze idą jedną serią: sesje są wyszukiwane raz, pogrupowane po routerach, z przerwą `pause_ms` między kolejnymi. Telnet (accel) i SSH (NE8000) używają jednej sesji na router; przy SSH polecenia wejścia do widoku AAA są wysyłane raz na serię. Limit `max_per_loop` nie dotyczy rozłączeń zleconych ręcznie listą loginów. Widoki i akcje korzystają z kopii sesji w pamięci procesu (bez RAW), odświeżanej po każdej zmianie cache w Redisie.

Widok „Akcje” filtruje akcje na OK, błędy i pominięte; pominięte są domyślnie ukryte. Liczniki w górnym pasku to ostatni cykl porównania: zmiany prędkości (CoA), rozłączenia, różnice bez akcji (`ignored`), klienci z bazy bez sesji (`missing_db`) i sesje spoza bazy (`orphaned`).

### 11.3 Przydatne polecenia

```bash
# status bez API
cd /opt/mpagr && sudo -u mpagr .venv/bin/python main.py status | jq

# jeden cykl (przy dry_run=true zero akcji)
sudo -u mpagr .venv/bin/python main.py poll | jq '.summary'

# testy automatyczne
python3 -m pytest -q tests

# test CLI accel
.venv/bin/python -m application.accel --probe 172.31.8.30 --dump | head -30

# skladnia JS w web.py
python3 - <<'PY'
from pathlib import Path
from application.web import PAGE
Path("/tmp/w.js").write_text(PAGE.split("<script>",1)[1].split("</script>",1)[0])
PY
node --check /tmp/w.js
```

---

## 12. Bezpieczeństwo

1. `data/config.json` w repozytorium nie zawiera sekretów - używa `${ENV}`. Wartości trzymaj w `/etc/mpagr/mpagr.env` (0600).
2. Klucze API: preferuj `sha256` zamiast wartości jawnej; osobny klucz na zespół; `enabled: false` zamiast kasowania.
3. TLS API: `api.tls.enabled: true`. Jeśli API nasłuchuje na `0.0.0.0`, TLS jest obowiązkowe.
4. Port SSH 55200 ogranicz firewallem do sieci zarządzającej.
5. `ssh.allow_exec` można wyłączyć, jeśli `ssh host "komenda"` nie jest potrzebne.
6. `safety.allow_router_cut: false` blokuje masowe rozłączenie routera w UI i API.
7. `dry_run: true` do czasu akceptacji `/diff`.
8. `auth.pam.isolated: true` chroni proces przed awarią modułu PAM.
9. `raw_exclude` nie kopiuje do cache pól wrażliwych z routerów.
10. Po zmianie `MPAGR_SESSION_SECRET` wszyscy użytkownicy web zostaną wylogowani.

### 12.1 Checklist wdrożeniowy

- `--check` bez błędów, porty 8088 i 55200 wolne
- `mpagr.env` uzupełniony, `chmod 600`
- `config.json`: routery, accel, `dry_run: true`
- `application.auth --pam-test` i `--groups` działają
- `application.auth --check-local` dla konta awaryjnego
- co najmniej jeden klucz API z rolą `readonly` (monitoring)
- `main.py poll` - sesje w cache, `/diff` sensowny
- `/actions` puste (poza `reported` w trybie monitor)
- `dry_run: false` dopiero po akceptacji `/diff`
- `accel.overrides`: `enforce` na jednym routerze, reszta `monitor`
- backup `/etc/mpagr` oraz klucza hosta SSH
- monitoring: `/health`, `/ui/status`, `journalctl`

---

## 13. Backup i odtwarzanie

```bash
# konfiguracja i klucze
sudo tar czf /var/backups/mpagr-etc-$(date +%F).tgz /etc/mpagr

# kopia Redisa
redis-cli BGSAVE
```

Odtworzenie na nowej maszynie: instalacja, przywrócenie `/etc/mpagr`, `systemctl restart mpagr`. Klucz hosta SSH przywróć z backupu, inaczej klienci dostaną zmianę fingerprintu.

---

## 14. API - skrót

Auth: `X-API-Key` albo `Authorization: Bearer`, albo ciasteczko sesji (web).

| Metoda | Ścieżka | Zakres | Opis |
|---|---|---|---|
| GET | `/health` | read | pełny status (dane `auth` tylko dla admina) |
| GET | `/auth/access` | admin | role, zakresy, klucze (bez sekretów), grupy, konta lokalne |
| GET | `/ui/status` | read | lekki status paska |
| GET | `/routers` | read | stan routerów |
| GET | `/config/routers` | read | lista do wyboru z liczbą sesji |
| GET | `/diag/interfaces` | read | router; interfejsy z opisami i liczbą sesji |
| GET | `/me` | read | principal i auth |
| GET | `/sessions` | read | router, login, ip, include_raw, limit, type |
| GET | `/sessions/{ip}` | read | jedna sesja |
| GET | `/diag/stats` | read | statystyki |
| GET | `/diag/sessions` | read | field, match, router, limit, page, sort, direction, include_raw, type |
| GET | `/diag/client/{ident}` | read | days, include_raw, history |
| GET | `/diag/history/{ident}` | read | radacct |
| GET | `/diag/timeline/{ident}` | read | oś czasu |
| GET | `/diff` | read | ostatnie porównanie |
| GET | `/radius/events` | read | limit, status (all, ok, rejected, ended), q, every |
| GET | `/radius/top` | read | reply (rejected, accepted), days, limit |
| GET | `/radius/deny` | read | q |
| GET | `/radius/deny/next-ip` | read | - |
| POST | `/radius/deny` | terminate | login, host, ip, disconnect |
| DELETE | `/radius/deny` | terminate | login, disconnect |
| GET | `/nat444` | read | ip albo login, days, limit, active_only |
| GET | `/nat444/find`, `/nat444/lookup`, `/nat444/session/{id}` | read | wyszukiwanie po adresie, porcie, sesji |
| GET | `/diag/history_mysql/{ident}` | read | próbki z `session_history` |
| GET | `/diag/action/{id}` | read | szczegóły akcji |
| GET | `/grafana/config`, `/grafana/panels`, `/grafana/embed/{login}` | read | integracja z Grafaną |
| GET | `/metrics` | wg `metrics.open` | metryki Prometheusa |
| GET | `/guide`, `/guide/{name}` | - | dokumentacja w przeglądarce (pliki z `docs/` katalogu aplikacji) |
| POST | `/refresh`, `/ui/login`, `/ui/logout` | terminate, - | odświeżenie, sesja web |
| POST | `/coa` | coa | login lub ip, down, up, wait |
| POST | `/disconnect` | terminate | login lub ip, wait |
| POST | `/diag/terminate` | terminate | field, match, router, method, force, dry_run, queue |
| POST | `/diag/terminate/bulk` | terminate | logins[], method, dry_run |
| POST | `/diag/refresh` | terminate | wymuszony odczyt; w sesji web tylko lokalny admin |
| GET | `/actions` | read | limit |
| GET | `/actions/{id}` | read | szczegóły |
| POST | `/poll` | terminate | wait |
| GET | `/jobs` | read | ostatnie zadania |
| GET | `/jobs/{id}` | read | wynik zadania |
| GET | `/log` | logs | ostatnie linie |
| GET | `/logs/meta` | logs | pliki logów |
| GET | `/logs/search` | logs | start, end, pattern, limit |
| GET | `/logs/download` | logs | start, end, pattern, fmt |
| GET | `/mem`, POST `/mem/{key}` | read, admin | flagi procesu |
| GET | `/ui` | - | konsola web |

Kody: 401 brak klucza, 403 brak zakresu lub blokada `field=router`, 404 brak sesji, 422 zła fraza, 500 błąd wewnętrzny (szczegóły w logu).

Przykłady:

```bash
KEY="klucz"; URL="http://127.0.0.1:8088"

curl -s -H "X-API-Key: $KEY" $URL/health | jq '.cache, .redis'
curl -s -H "X-API-Key: $KEY" "$URL/sessions?login=h3ctest@multiplay.pl" | jq
curl -s -H "X-API-Key: $KEY" "$URL/diag/sessions?field=ip&match=10.30.&router=agr30" | jq '.count'

curl -s -X POST -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"login":"h3ctest@multiplay.pl","down":100000,"up":50000}' $URL/coa | jq

curl -s -X POST -H "X-API-Key: $KEY" -H 'content-type: application/json' \
  -d '{"login":"h3ctest@multiplay.pl","queue":true}' $URL/diag/terminate | jq
curl -s -H "X-API-Key: $KEY" $URL/jobs/<job_id> | jq '.status, .result'

curl -s -H "X-API-Key: $KEY" "$URL/logs/search?start=2026-10-30T08:00&pattern=ERROR" | jq '.count'
curl -s -H "X-API-Key: $KEY" -OJ "$URL/logs/download?start=2026-10-30T08:00&pattern=ERROR&fmt=txt"
```

---

## 15. Kolejność pierwszeństwa przy rozłączaniu

```
dry_run=true          -> akcja nie leci, status skipped
router.mode=monitor   -> akcja dla tego routera ma status reported
orphan_policy=report  -> sesje nieznane zrodlom sa tylko raportowane
allow_missing=false   -> przy padnietym zrodle brak disconnectow sierot
action_cooldown       -> ta sama akcja dla IP nie powtorzy sie w T
missing_guard         -> blokada, gdy sierot jest zbyt duzo
force                 -> pomija max_targets w shellu i API
```

Wybór metody: `auto` = accel -> telnet, NE8000 -> ssh. Jawne `radius` działa tylko dla NE8000.

---

### Reguły akcji

| Sytuacja | Akcja |
|---|---|
| IPv4 lub login inny niż w bazie | Disconnect |
| IPv6 lub PD inny niż w bazie | Disconnect |
| klient ma IPv6 lub PD, baza (isas, mms) nie ma | Disconnect |
| baza ma IPv6, klient go nie używa | bez akcji |
| inna prędkość | CoA; na accel rozłączenie |
| klient nie występuje w bazie | Disconnect przy `orphan_policy: terminate` |

Zabezpieczenia przed masowymi akcjami:

- błąd odczytu któregoś źródła bazy wstrzymuje wszystkie akcje w tym cyklu,
- `pppoe.change_guard`: powyżej `max_disconnects` (50) rozłączeń albo `max_coa` (300) CoA w jednym porównaniu akcje tego rodzaju są wstrzymywane,
- `pppoe.missing_guard`: limit rozłączeń klientów nieobecnych w bazie,
- wstrzymane akcje widać w `/diff` (`blocked_reason`, `held`) i w logu; po sprawdzeniu danych można podnieść limit.

## 16. Porządki: elementy zbędne i zdublowane

Stan po przeglądzie z 2026-12-16 (wersja 1.3). Poza usunięciem pakietu `booktype` nic z tej listy nie zostało jeszcze skasowane.

### 16.1 Klucze konfiguracji do usunięcia (kod ich nie odczytuje lub nie używa)

| Klucz | Uwagi |
|---|---|
| `compare_blocked_time` | występuje tylko w wartościach domyślnych |
| `api.token` | zastąpiony przez `api.keys[]` |
| `api.ui_port` | tylko wypisywany przez `main.py web` |
| `radius.history_days` | brak odczytu |
| `radius.allow_without_session_id` | w kodzie na stałe `false` |
| `pppoe.actions_via_queue`, `action_error_cooldown`, `access_source_warmup_seconds` | brak odczytu |
| `pppoe.block_rates`, `compare_debug`, `debug_ident` | brak odczytu |
| `pppoe.accel.*` | brak użycia |
| `pppoe.history.days`, `heartbeat`, `backend` | bez wpływu na działanie |
| `pppoe.access_source`, `access_cmd_*`, `access_*_timeout`, `access_dump`, `access_mode`, `access_telemetry_warmup` | czytane tylko przez nieużywaną funkcję `huawei_access.collect_for_router` |
| `pppoe.disconnect_missing` | przestarzały, użyj `orphan_policy` |
| `gnmi.columns_workers`, `columns_batch` | pojawiają się tylko w komunikacie logu |
| `gnmi.columns_flow_every`, `columns_qos_every` | brak odczytu |
| `router.<NAZWA>.watch_interval` | działa tylko `pppoe.watch_interval` |
| sekcja `telemetry` (najwyższy poziom) | brak odczytu |
| sekcja `tacacs`, zmienna `MPAGR_TACACS_KEY` | TACACS+ nie jest używany |
| `nat444.database`, `table` | nazwa tabeli zaszyta w zapytaniu |

### 16.2 Duplikaty

| Co | Gdzie | Propozycja |
|---|---|---|
| dni historii radacct | `radius.radacct_days`, `pppoe.diagnostics.radacct_days` | jeden klucz |
| historia sesji | `pppoe.history` (odczyt) i `history_db` (zapis) | jedna sekcja |
| adres Grafany | `grafana.url` i `grafana.upstream` | jeden adres |
| wiek danych telemetrycznych | `router.<NAZWA>.access_telemetry_max_age` i `pppoe.access_telemetry_max_age` | tylko w `router` |
| aliasy NAS | `radius_nas` i pięć aliasów | zostawić `radius_nas` |
| startowy config | `deploy/config.example.json` i tekst w `deploy/install_mpagry.sh` | instalator powinien kopiować plik przykładowy |
| unit systemd | `bin/mpagr.service` i `deploy/mpagr.service` (inne konto i plik env) | zostawić `deploy/mpagr.service` |
| ścieżka configu | cron: `/opt/mpagr/data/config.json`, instalacja: `/etc/mpagr/data/config.json` | ujednolicić w `deploy/cron` |
| panele Grafany w GUI | stała `GRAFANA` w `web.py` i sekcja `grafana` | tylko config |

### 16.3 Nieużywany kod i pakiety

Pakiety w `requirements.txt` bez importu w kodzie: `prettytable`, `grpcio`, `protobuf` (telemetria korzysta z programu `gnmic`). Pakiet `booktype` usunięto (w czystym środowisku psuł import `redis`).

| Plik | Elementy |
|---|---|
| całe moduły | `redis_queue.py`, `telemetry.py` |
| `gnmi_dialin.py` | `create_telemetry_router` nie jest podpięty w API, `/telemetry/*` nie działa |
| `huawei_access.py` | `collect_for_router`, `AccessCollector` |
| `router.py` | `parse_pppoe_brief_cids`, `_clone_worker`, `by_kind`, `by_group`, `poll_all` |
| `api.py` | `_slim_nat444`, import `zipfile` |
| `web.py` (JS) | `chartBars`, `chartTraffic`, `routerMassTerminate`, pierwsza `loadGrafana` z `grafanaUrl`, zdublowane `parseBytes`, `fmtBytes`, `shortLogin`, `chartActions` |
| `db.py` | `sql_radius_pppoe_sessions`, `isas_speed` |
| `pppoe.py` | `date_string_to_seconds`, `is_open` |
| `client.py` | `iface_vlan`, `_raw_params`, `merge_customer`, `band_text`, `db_band`, `raw_rows` |
| `cache.py`, `history.py`, `radius.py` | `StateStore.incr`, `HistoryStore.sample` (pusta), `history.series`, `radius._cache_key` |
| `table.py` | `render_kv`, `bar`, `flatten` |
| `auth.py`, `paths.py`, `redis_server.py` | `AuthManager.keys_public`, `project_root`, `RedisProxy.raw`, `RedisGuard.health` |
| `agr.py` | powtórzony `import time`, instrukcja `self.ppp = self.ppp` |

---

## 17. Konsola web - instrukcja

Adres: `/ui`. Przycisk „?” w prawym górnym rogu otwiera opis bieżącego widoku. Ta dokumentacja jest pod `/guide`; serwer czyta ją z katalogu `docs/` aplikacji, więc po aktualizacji kodu pokazuje tę samą wersję.

Górny pasek pokazuje liczbę sesji, wiek ostatniego odczytu, liczbę zadań w kolejce i wynik ostatniego porównania z bazą: CoA, rozłączenia, różnice bez akcji, offline (klienci z bazy bez sesji) i spoza bazy (sesje bez wpisu w bazie). Przycisk „Odczytaj z routerów” widzi tylko lokalne konto `admin`.

### Widok Statystyki

- Kafle: aktywne sesje, klienci w blokadzie, IPv6 ND i PD, transfer łączny.
- Wykresy: sesje PPPoE i IPoE (razem i dla każdego routera), największe pobieranie i wysyłanie, czas trwania sesji, akcje z 24 godzin, sesje według prędkości.
- „Sesje na interfejsach”: karta na router z liczbą sesji, transferem i opisem każdego interfejsu. Długości pasków są porównywalne między routerami.

### Widok Sesje

- Przełącznik Wszystkie / PPPoE / IPoE zawęża listę.
- Pole „Router” zawęża listę do jednego routera; liczba obok nazwy to liczba jego sesji.
- Po wybraniu pola „Interfejs” konsola podpowiada interfejsy z opisami; można wpisać fragment nazwy lub opisu. Wybranie podpowiedzi ustawia także router. Pełna nazwa (np. `VE0/1/2.29`) pokazuje tylko ten interfejs, fragment - wszystkie pasujące.
- Wyszukiwanie po loginie, IP, MAC, ID klienta, User-Group, interfejsie, IPv6, PD, prędkości lub stanie; fraza ma co najmniej 2 znaki, puste pole oznacza wszystkie.
- Kliknięcie nagłówka kolumny sortuje, ponowne kliknięcie odwraca kierunek.
- „rozłącz zaznaczone” dotyczy zaznaczonych wierszy na widocznej stronie.
- Czerwony wiersz to klient w blokadzie. Znaczniki przy IPv6 opisują różnice między bazą a routerem.

### Widok Klient

Podaj login lub IP. Karta pokazuje prędkość (router i baza), bieżące obciążenie, transfer w sesji, dane sesji (z opisem interfejsu z routera), adresy i abonenta, a pod nią historię sesji, NAT444 i reguły firewalla. Pole „dni” ogranicza historię; dla dłuższej sesji jest ona liczona od zalogowania. Dla klienta offline widać ostatnią sesję.

### Widok Logowania

Dane pochodzą z bazy RADIUS (`mysql.radius`). Haseł konsola nie odczytuje.

- „Próby logowania”: najnowsze logowania, domyślnie jedno (ostatnie) na login; „każda próba osobno” pokazuje wszystkie. Zielony wiersz to udane logowanie, czerwony - odrzucone, żółty - udane, po którym sesja już się zakończyła (z powodem rozłączenia). Kliknięcie wiersza pokazuje router, port, IP, MAC i czasy sesji, a kliknięcie loginu otwiera kartę klienta. Szukać można po loginie, adresie IP lub MAC, w okresie `radius.login_search_days` (domyślnie 30 dni).
- „Błędne logowania” i „Najczęściej łączący się”: top 10 lub 100 loginów za dziś, 7 albo 30 dni, z widoku `pppoe_login_counters`. Znacznik „online” oznacza, że klient ma teraz sesję. Oba zestawienia dla bieżącego dnia są też w statystykach.

Sesję przypisuje się do próby logowania, gdy zaczęła się do 45 sekund po niej. Konto bazy potrzebuje `SELECT` na `radpostauth`, `radacct` i `pppoe_login_counters` (inną nazwę widoku ustawia `radius.login_counters`). Widok `pppoe` nie jest potrzebny. Dla sesji trwającej zamiast czasu trwania pokazywany jest czas ostatniej aktualizacji.

Te same dane są w API (wystarczy klucz z prawem `read`):

```bash
# ostatnie logowania; status: all, ok, rejected, ended; q: login, IP lub MAC
curl -s -H "X-API-Key: $KEY" "$URL/radius/events?limit=100&status=ended"
curl -s -H "X-API-Key: $KEY" "$URL/radius/events?q=6c11-baac-1e7d&every=true"
# top błędnych i udanych logowań; days: 1-90, limit: 1-500
curl -s -H "X-API-Key: $KEY" "$URL/radius/top?reply=rejected&days=1&limit=10"
curl -s -H "X-API-Key: $KEY" "$URL/radius/top?reply=accepted&days=7&limit=100"
```

`/radius/events` zwraca `rows`: `login`, `time`, `state` (`ok`, `rejected`, `ended`), a dla znalezionej sesji też `router`, `port`, `ip`, `mac`, `start`, `update`, `stop`, `seconds`, `cause`, `cause_code`. `/radius/top` zwraca `rows`: `login`, `attempts`, `last_day`, `online`, `blocked`.

### Blokady PPPoE

Zakładka „Blokady” w Logowaniach zarządza tabelą `radius.deny_pppoe`. Wpis dostaje adres z puli `deny.network`, prędkość `deny.speed`, opis (kolumna `host`, zapisywany bez polskich znaków) i losowe hasło, którego konsola nie odczytuje. Puste pole adresu oznacza pierwszy wolny: niezajęty we wpisach `deny_pppoe`, `wwnet_pppoe`, `test_pppoe` ani przez aktywną sesję. Przycisk „zablokuj” przy błędnych i najczęstszych logowaniach otwiera formularz z wpisanym loginem. Loginów IPoE nie można tu dodać.

Blokada działa od następnego logowania klienta, dlatego domyślnie trwająca sesja tego loginu (i tylko jego) jest rozłączana. To samo dzieje się po usunięciu wpisu, żeby klient wrócił do zwykłych ustawień. Stan wpisu:

- „w blokadzie” - klient ma sesję z adresem z wpisu,
- „sesja sprzed blokady” - ma sesję z innym adresem (także przez chwilę po rozłączeniu, do następnego odczytu z routera),
- „offline” - nie ma sesji.

Źródło `deny` musi być na liście `pppoe.sources`, inaczej MPAGR potraktuje zablokowane sesje jako nieobecne w bazie. Konto bazy potrzebuje `SELECT`, `INSERT` i `DELETE` na `radius.deny_pppoe`. Dodawać i usuwać mogą role z prawem `terminate`.

```bash
curl -s -H "X-API-Key: $KEY" "$URL/radius/deny"
curl -s -H "X-API-Key: $KEY" -H "content-type: application/json" \
  -d '{"login":"klient@example.invalid","host":"nadmierne logowania"}' "$URL/radius/deny"
curl -s -X DELETE -H "X-API-Key: $KEY" "$URL/radius/deny?login=klient@example.invalid"
```

### Podgląd logowań dla innych działów

Pod adresem `/logowania` jest podstrona tylko do odczytu: próby logowania z powodami rozłączeń, błędne logowania i najczęściej łączący się. Nie ma na niej blokad, przycisków akcji ani reszty konsoli. Druga zakładka, Diagnostyka, pokazuje skrót o kliencie.

Logowanie kontem domenowym przez LDAP. Sesja i ciasteczko są osobne: konto z tej strony nie ma dostępu do `/ui` ani API, a klucze API i konta konsoli nie otwierają podglądu. Po restarcie MPAGR trzeba zalogować się ponownie. Po 5 błędnych hasłach dla loginu (albo 20 z jednego adresu) w ciągu 5 minut kolejne próby są wstrzymywane, żeby nie zablokować konta w domenie.

Logowania, odmowy, wylogowania i każdy odczyt (z wyszukiwaną frazą) trafiają do `dostepy-logowania.log` w katalogu logów. Haseł dziennik nie zawiera.

#### Zakładka Diagnostyka

Pole przyjmuje IP, login lub MAC (w dowolnym zapisie). Pokazuje tę samą kartę co góra szczegółów klienta w `/ui`: stan, login, adres, czas sesji, router, prędkość, transfer w sesji, sesję i adresy, bez danych abonenta i bez akcji. Login na liście logowań otwiera tę zakładkę dla klienta. Przycisk pod kartą wraca do listy logowań przefiltrowanej po tym kliencie.

Dane pochodzą z pamięci MPAGR, a nie z odczytu na żywo z routera, więc nad kartą jest informacja, ile sekund temu router był czytany. Gdy dane mają ponad 5 minut, ostrzeżenie robi się żółte. Ta sama informacja jest w karcie klienta w `/ui` (pole `cache_age` w odpowiedzi `/diag/client`). Obie strony budują kartę tym samym kodem (`Diagnostics._card_for` i `clientCardHtml`), więc zmiana pola w jednym miejscu pojawia się w drugim. Każde wyszukiwanie trafia do `dostepy-logowania.log`.

### Adresy MAC i powody rozłączenia

MAC jest zawsze pokazywany jako `6c:11:ba:ac:1e:7d` (małe litery, dwukropki). Wyjątkiem są loginy IPoE (`6c11:baac:1e7d@domena`) i surowe zrzuty z routera. Szukać można w dowolnym zapisie: `6C-11-BA-AC-1E-7D`, `6c11-baac-1e7d`, `6c11.baac.1e7d`, `6c11baac1e7d`, także po początku adresu w listach. Pełny MAC można podać zamiast loginu w karcie klienta, osi czasu, historii, NAT444, `/coa` i `/disconnect` (CoA i Disconnect tylko gdy wskazuje jedną sesję).

Powód rozłączenia ma postać polsko-angielską, np. `utrata połączenia (Lost-Carrier)`. W API pole `cause` zawiera ten opis, a `cause_code` sam kod z RADIUS.

### Widok Oś czasu

Login lub IP i okres (1, 3, 7, 30 dni albo własna liczba). Pasy pokazują sesje, adresy, prędkości i NAT w czasie. Kliknięcie paska otwiera szczegóły.

### Widok NAT444

- Po IP klienta lub loginie: aktywne przypisania oraz zakończone w wybranej liczbie dni.
- Kto miał publiczny IP i port o danej porze: podaj publiczny IP, port i czas (puste pole oznacza teraz).
- Wszystkie przypisania publicznego IP i portu.

### Widok Akcje

Lista wysłanych zmian prędkości i rozłączeń z wynikiem. Filtry: OK, błędy, pominięte (domyślnie ukryte) oraz pole tekstowe.

### Widok Rozłączanie

Rozłącza sesje pasujące do kryterium. Metoda wg routera: NE8000 przez RADIUS, accel-ppp przez Telnet. Powyżej limitu `pppoe.diagnostics.max_targets` potrzebne jest zaznaczenie „pomiń limit”.

### Widok Logi

Przeszukuje pliki logów w podanym zakresie czasu, z opcjonalnym filtrem tekstowym, i pozwala pobrać wynik.
