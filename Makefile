CC = gcc
CFLAGS = -Wall -Wextra -Wpedantic -std=c11 -O2 -Iinclude
LDLIBS = -lm

TARGET = malvc
SRC = src/main.c src/loader.c src/entropy.c src/strings.c src/elf.c src/pe.c src/heuristics.c

all: $(TARGET)

$(TARGET): $(SRC) include/malvc.h
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
