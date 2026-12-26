CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -fPIC

OBJS = argon_sys.o argon_elf.o argon_tar.o argon_seccomp.o argon_oci.o argon_build.o argon_state.o argon_net.o argon_crypto.o argon_doctor.o argon_ffi.o

.PHONY: all shared clean

all: libargon_sys.a argon-boot

shared: libargon_sys.so

argon_sys.o: argon_sys.c argon_sys.h argon_elf.h argon_seccomp.h
	$(CC) $(CFLAGS) -c argon_sys.c -o argon_sys.o

argon_elf.o: argon_elf.c argon_elf.h
	$(CC) $(CFLAGS) -c argon_elf.c -o argon_elf.o

argon_tar.o: argon_tar.c argon_tar.h argon_sys.h
	$(CC) $(CFLAGS) -c argon_tar.c -o argon_tar.o

argon_seccomp.o: argon_seccomp.c argon_seccomp.h
	$(CC) $(CFLAGS) -c argon_seccomp.c -o argon_seccomp.o

argon_oci.o: argon_oci.c argon_oci.h argon_sys.h argon_tar.h
	$(CC) $(CFLAGS) -c argon_oci.c -o argon_oci.o

argon_build.o: argon_build.c argon_build.h
	$(CC) $(CFLAGS) -c argon_build.c -o argon_build.o

argon_state.o: argon_state.c argon_state.h argon_sys.h
	$(CC) $(CFLAGS) -c argon_state.c -o argon_state.o

argon_net.o: argon_net.c argon_net.h argon_sys.h
	$(CC) $(CFLAGS) -c argon_net.c -o argon_net.o

argon_crypto.o: argon_crypto.c argon_crypto.h
	$(CC) $(CFLAGS) -c argon_crypto.c -o argon_crypto.o

argon_doctor.o: argon_doctor.c argon_doctor.h argon_net.h argon_sys.h
	$(CC) $(CFLAGS) -c argon_doctor.c -o argon_doctor.o

argon_ffi.o: argon_ffi.c argon_ffi.h argon_crypto.h argon_doctor.h argon_oci.h argon_state.h
	$(CC) $(CFLAGS) -c argon_ffi.c -o argon_ffi.o

libargon_sys.a: $(OBJS)
	ar rcs libargon_sys.a $(OBJS)

libargon_sys.so: $(OBJS)
	$(CC) -shared $(OBJS) -o libargon_sys.so

argon-boot: argon_boot.c argon_sys.h argon_elf.h argon_tar.h argon_oci.h argon_build.h argon_state.h argon_net.h argon_crypto.h argon_doctor.h argon_ffi.h libargon_sys.a
	$(CC) $(CFLAGS) argon_boot.c -L. -largon_sys -o argon-boot

clean:
	rm -f $(OBJS) libargon_sys.a libargon_sys.so argon-boot
