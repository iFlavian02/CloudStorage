CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -pthread -I. -MMD -MP
LDFLAGS := -pthread

GTK_CFLAGS = $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS   = $(shell pkg-config --libs gtk+-3.0)

SERVER_LIBS := -lsqlite3 -lssl -lcrypto
CLIENT_LIBS := $(GTK_LIBS) -lssl -lcrypto
CRYPTO_LIBS := -lssl -lcrypto
DB_LIBS     := -lsqlite3

BUILD_DIR  := build
CERTS_DIR  := certs
SERVER_BIN := $(BUILD_DIR)/pcs_server
CLIENT_BIN := $(BUILD_DIR)/pcs_client

TEST_PROTOCOL_BIN := $(BUILD_DIR)/test_protocol
TEST_CRYPTO_BIN   := $(BUILD_DIR)/test_crypto
TEST_DB_BIN       := $(BUILD_DIR)/test_db
TEST_STORAGE_BIN  := $(BUILD_DIR)/test_storage
TEST_BINS := $(TEST_PROTOCOL_BIN)
ifneq ($(wildcard tests/test_crypto.c),)
TEST_BINS += $(TEST_CRYPTO_BIN)
endif
ifneq ($(wildcard tests/test_db.c),)
TEST_BINS += $(TEST_DB_BIN)
endif
ifneq ($(wildcard tests/test_storage.c),)
TEST_BINS += $(TEST_STORAGE_BIN)
endif

COMMON_SRCS := $(wildcard common/*.c)
SERVER_SRCS := $(COMMON_SRCS) $(wildcard server/*.c)
CLIENT_SRCS := $(COMMON_SRCS) $(wildcard client/*.c)

TEST_PROTOCOL_SRCS := $(COMMON_SRCS) tests/test_protocol.c
TEST_CRYPTO_SRCS   := common/crypto.c tests/test_crypto.c
TEST_DB_SRCS       := server/db.c tests/test_db.c
TEST_STORAGE_SRCS  := server/storage.c common/crypto.c tests/test_storage.c

SERVER_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(SERVER_SRCS))
CLIENT_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(CLIENT_SRCS))
TEST_OBJS   := $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_PROTOCOL_SRCS) $(TEST_CRYPTO_SRCS) $(TEST_DB_SRCS) $(TEST_STORAGE_SRCS))
DEPS        := $(sort $(SERVER_OBJS:.o=.d) $(CLIENT_OBJS:.o=.d) $(TEST_OBJS:.o=.d))

.PHONY: all server client test certs clean

all: server client

server: $(SERVER_BIN)

client: $(CLIENT_BIN)

certs: $(CERTS_DIR)/server.crt $(CERTS_DIR)/server.key

$(CERTS_DIR)/server.crt $(CERTS_DIR)/server.key:
	@mkdir -p $(CERTS_DIR)
	openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout $(CERTS_DIR)/server.key \
		-out $(CERTS_DIR)/server.crt \
		-days 365 \
		-subj "/CN=localhost" \
		-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
	@chmod 600 $(CERTS_DIR)/server.key

test: $(TEST_BINS)
	@for t in $(TEST_BINS); do ./$$t || exit 1; done

$(SERVER_BIN): $(SERVER_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(SERVER_LIBS)

$(CLIENT_BIN): $(CLIENT_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(CLIENT_LIBS)

$(TEST_PROTOCOL_BIN): $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_PROTOCOL_SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_CRYPTO_BIN): $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_CRYPTO_SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(CRYPTO_LIBS)

$(TEST_DB_BIN): $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_DB_SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(DB_LIBS)

$(TEST_STORAGE_BIN): $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_STORAGE_SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(CRYPTO_LIBS)

$(BUILD_DIR)/client/gui_main.o: client/gui_main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
