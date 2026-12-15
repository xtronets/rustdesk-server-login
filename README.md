# rustdesk-server + logowanie

Oficjalny [rustdesk-server](https://github.com/rustdesk/rustdesk-server) z jedną
poprawką: hbbs obsługuje klientów zalogowanych do serwera API. Bez niej klient
1.4.1+ po zalogowaniu kończy z `Failed to secure tcp: deadline has elapsed`.

Klient 1.5+ dostaje osobny klucz szyfrujący na każdy kierunek, starszy jeden wspólny
(tak samo jak w hbb_common klienta).

Podmieniany jest tylko plik `hbbs` w oficjalnym obrazie. `hbbr` pozostaje oryginalny.

## Jak to działa

Codziennie GitHub Actions sprawdza, czy wyszło nowe oficjalne wydanie. Jeśli tak:

1. pobiera jego kod i nakłada łatkę (`patch/`),
2. kompiluje hbbs i testuje go udawanym klientem (`tests/handshake.py`),
3. publikuje `ghcr.io/xtronets/rustdesk-server` oraz `rustdesk-server-s6`
   z tagami `WERSJA` i `latest` (amd64).

Gdy łatka przestanie pasować albo test nie przejdzie, nic nie jest publikowane,
`latest` zostaje na poprzedniej wersji, a GitHub zgłasza nieudane uruchomienie.

## Uruchomienie repozytorium

1. W zakładce Actions poczekaj na zakończenie zadania `build`.
2. W Packages ustaw oba pakiety jako publiczne (albo zaloguj Dockera do ghcr.io).

## Podmiana na serwerze

Najpierw zrób kopię katalogu z danymi (`id_ed25519`, `id_ed25519.pub`, `db_v2.sqlite3`).
Potem w swoim compose zmień jedną linię, w usłudze hbbs:

```yaml
    image: ghcr.io/xtronets/rustdesk-server:latest
```

Jeśli używasz obrazu `rustdesk-server-s6`, wpisz `rustdesk-server-s6:latest`.
Powrót to przywrócenie oficjalnego obrazu: dane się nie zmieniają.

hbbs musi mieć klucz prywatny, czyli działać z plikiem `id_ed25519`. Jeśli w `-k`
podany jest sam klucz publiczny, wymiana kluczy się nie włączy.

## Konta i książka adresowa

Dostarcza je osobny kontener z API, obok serwera. Przykład z
[CortenDesk](https://github.com/marcpope/cortendesk), z wyłączonym wbudowanym serwerem:

```yaml
  cortendesk:
    image: ghcr.io/marcpope/cortendesk:latest
    environment:
      APP_URL: http://ADRES:8090
      CORTENDESK_EMBEDDED_SERVER: "false"
      CORTENDESK_ID_SERVER: ADRES:21116
      CORTENDESK_RELAY_SERVER: ADRES:21117
      CORTENDESK_PUBLIC_KEY: "zawartość id_ed25519.pub"
      CORTENDESK_ADMIN_USER: admin
      CORTENDESK_ADMIN_PASSWORD: "ustaw-silne-haslo"   # usuń po pierwszym logowaniu
      TRUSTED_PROXIES: "127.0.0.1"                     # tylko bez reverse proxy
    volumes: ["./cortendesk:/data"]
    ports: ["8090:8080"]
    restart: unless-stopped
```

Na Synology najpierw utwórz folder `cortendesk`, bo Docker nie zrobi tego sam.
Po zalogowaniu włącz 2FA i zatwierdzanie nowych urządzeń.

W kliencie: Ustawienia → Sieć → Serwer API = `http://ADRES:8090`, potem zaloguj się.
Nie wystawiaj tego portu do internetu bez HTTPS.

Licencja: AGPL-3.0, tak jak rustdesk-server.
