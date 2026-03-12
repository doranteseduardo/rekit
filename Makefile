CC      = cc
BREW    = $(shell brew --prefix 2>/dev/null || echo /usr/local)
CFLAGS  = -O2 -Wall -Wextra -Iinclude -I$(BREW)/include
LDFLAGS = -L$(BREW)/lib -lcapstone -lm

SRC     = src/main.c src/util.c src/recon.c src/disasm.c src/emu.c src/report.c src/rodata.c src/harness.c src/idisasm.c src/dataflow.c src/asn1parse.c src/cryptopat.c src/export.c
OBJ     = $(SRC:.c=.o)
BIN     = rekit

.PHONY: all clean

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c include/rekit.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJ) $(BIN)
