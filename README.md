# Personal Cloud Storage — Prototip (Livrabil 2)

Prototip implementat în **C11** pentru un sistem de stocare cloud personal bazat pe protocolul binar **PCSP v1** (*Personal Cloud Storage Protocol*):
- **Server concurent TCP** (`pthread`, un thread detașat per client) cu recunoaștere, deserializare și validare completă pentru toate cele 15 comenzi PCSP v1 (`CMD_REGISTER` .. `CMD_PING`) și răspunsuri `ACK` / `ERR`.
- **Client GUI GTK 3** cu execuție non-blocantă a operațiilor de rețea (thread-uri worker + `g_idle_add`) și **Consolă de Protocol** în timp real.

## Dependențe

Pe Ubuntu / Debian:

```bash
sudo apt update
sudo apt install build-essential libgtk-3-dev pkg-config
```

Opțional, pentru testele de concurență și verificarea memoriei:

```bash
sudo apt install python3 valgrind
```

## Structura proiectului

- `common/` — definiția și serializarea/deserializarea protocolului binar PCSP v1 (`protocol.h`, `protocol.c`)
- `server/` — serverul TCP concurent și dispatcher-ul de comenzi (`main.c`, `client_handler.h`, `client_handler.c`, `session.h`)
- `client/` — stratul de rețea thread-safe (`net_client.h`, `net_client.c`) și interfața grafică GTK 3 (`gui_main.c`)
- `tests/` — unit teste pentru protocol (`test_protocol.c`) și test de concurență TCP (`test_server_concurrency.py`)
- `Makefile` — sistemul de build (`all`, `server`, `client`, `test`, `clean`)

## Compilare

```bash
make clean && make all
```

Ținte disponibile:
- `make all` — construiește `build/pcs_server` și `build/pcs_client`
- `make server` — construiește doar `build/pcs_server`
- `make client` — construiește doar `build/pcs_client`
- `make test` — compilează și rulează unit testele `build/test_protocol`
- `make clean` — șterge directorul `build/`

## Rulare

1. Pornește serverul (port implicit `8080`, oprire curată cu `Ctrl+C` / `SIGINT`):

```bash
./build/pcs_server 8080
```

2. Pornește unul sau mai mulți clienți GUI simultan (pentru a demonstra concurența):

```bash
./build/pcs_client &
./build/pcs_client &
```

## Verificare și teste

- **Unit teste protocol PCSP v1**:

```bash
make test
```

- **Test concurență server (5 clienți simultani, toate cele 15 opcode-uri)**:

```bash
./build/pcs_server 8080 &
python3 tests/test_server_concurrency.py 127.0.0.1 8080
```

- **Verificare memory leaks cu Valgrind**:

```bash
valgrind --leak-check=full ./build/pcs_server 8080
```
