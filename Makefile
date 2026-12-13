CC ?= gcc
OPT = -std=c11 -O3 -fPIC -Wall -Wextra -Werror -march=armv8-a+crypto -mtune=cortex-a76.cortex-a55
all: sha256d.so
sha%.o: sha256d.c
	$(CC) $(OPT) $(CFLAGS) -DLANES=$* -c $< -o $@
sha2.o: CFLAGS += -DUSE_ASM2
scan2.o: scan2.S
	$(CC) -fPIC -march=armv8-a+crypto -c $< -o $@
scan2big.o: scan2.S
	$(CC) -fPIC -march=armv8-a+crypto -DBIG_CORE -c $< -o $@
sha256d.so: sha1.o sha2.o sha3.o scan2.o scan2big.o
	$(CC) -shared -Wl,-z,now,-z,relro,-z,noexecstack -o $@ $^
test: all
	python3 -m unittest -v
clean:
	rm -f sha1.o sha2.o sha3.o scan2.o scan2big.o sha256d.so
.PHONY: all test clean
