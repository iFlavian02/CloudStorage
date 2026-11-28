CC      := gcc
CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -D_POSIX_C_SOURCE=200809L -pthread -I. -MMD -MP
LDFLAGS := -pthread

GTK_CFLAGS = $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS   = $(shell pkg-config --libs gtk+-3.0)

BUILD_DIR  := build
SERVER_BIN := $(BUILD_DIR)/pcs_server
CLIENT_BIN := $(BUILD_DIR)/pcs_client
TEST_BIN   := $(BUILD_DIR)/test_protocol

COMMON_SRCS := common/protocol.c
SERVER_SRCS := $(COMMON_SRCS) $(wildcard server/*.c)
CLIENT_SRCS := $(COMMON_SRCS) $(wildcard client/*.c)
TEST_SRCS   := $(COMMON_SRCS) tests/test_protocol.c

SERVER_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(SERVER_SRCS))
CLIENT_OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(CLIENT_SRCS))
TEST_OBJS   := $(patsubst %.c,$(BUILD_DIR)/%.o,$(TEST_SRCS))
DEPS        := $(sort $(SERVER_OBJS:.o=.d) $(CLIENT_OBJS:.o=.d) $(TEST_OBJS:.o=.d))

.PHONY: all server client test clean

all: server client

server: $(SERVER_BIN)

client: $(CLIENT_BIN)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(SERVER_BIN): $(SERVER_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^

$(CLIENT_BIN): $(CLIENT_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ $(GTK_LIBS)

$(TEST_BIN): $(TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^

$(BUILD_DIR)/client/gui_main.o: client/gui_main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
