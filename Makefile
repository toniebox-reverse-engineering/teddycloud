
## generic paths
BIN_DIR        = bin
OBJ_DIR        = obj
SRC_DIR        = src
CONTRIB_DIR    = contrib
INSTALL_DIR    = install
PREINSTALL_DIR = $(INSTALL_DIR)/pre
WEB_SRC_DIR    = teddycloud_web
WEB_BUILD_DIR  = dist
WEB_DIR        = data/www/web
ZIP_DIR        = install/zip

EXECUTABLE     = $(BIN_DIR)/teddycloud$(EXEC_EXT)
LINK_LO_FILE   = $(EXECUTABLE).lo
PLATFORM      ?= linux
OPTI_LEVEL    ?= -O2
TEST_API_HTTP_PORT ?= 0
TEST_API_HTTPS_PORT ?= 0
TEST_API_HTTPS_API_PORT ?= 0
TEST_AUTH_HTTP_PORT ?= 0
TEST_AUTH_HTTPS_PORT ?= 0
TEST_AUTH_HTTPS_API_PORT ?= 0

ifeq ($(OS),Windows_NT)
	SHELL_ENV ?= cmd
#	build_arch:="$(shell powershell -NoProfile -Command "$$Env:PROCESSOR_ARCHITECTURE")"
#   TODO
	build_arch:="AMD64-tbd"
	build_os_id:="windows"
else
	SHELL_ENV ?= bash
	build_arch:="$(shell uname -m)"
	build_os_id:="$(shell grep "^ID=" /etc/os-release | cut -d'=' -f2- | tr -d '"')"
endif

ifeq ($(shell getconf LONG_BIT), 64)
    build_arch_bits = 64
else
    build_arch_bits = 32
endif

ifdef RUNTIME_BASE_PATH
	CFLAGS+=-DBASE_PATH=\"$(RUNTIME_BASE_PATH)\"
endif
ifdef CONFIG_RUNTIME_BASE_PATH
	CFLAGS+=-DCONFIG_BASE_PATH=\"$(CONFIG_RUNTIME_BASE_PATH)\"
endif

ifeq ($(SHELL_ENV),cmd)
build_rawDateTime:="${shell date /t} ${shell time /t}"
else
build_rawDateTime:="${shell date "+%Y-%m-%d %H:%M:%S %z"}"
endif

GIT_DIRTY ?= 1
GIT_BUILD_TIME ?= unknown
GIT_SHORT_SHA ?= unknown
GIT_SHA ?= unknown
GIT_TAG ?= unknown
build_gitDirty:=$(shell git diff --quiet 2>/dev/null && echo '0' || echo $(GIT_DIRTY))
build_gitDateTime:="$(shell git log -1 --format=%ai 2>/dev/null || echo $(GIT_BUILD_TIME))"
build_gitShortSha:=${shell git rev-parse --short HEAD 2>/dev/null || echo $(GIT_SHORT_SHA)}
build_gitSha:=${shell git rev-parse HEAD 2>/dev/null || echo $(GIT_SHA)}
build_gitTag:=${shell git describe --tags --exact-match $(build_gitSha) 2>/dev/null || echo $(GIT_TAG)}
build_platform:=$(PLATFORM)
build_os:="$(OS)"

CFLAGS_VERSION:=-DBUILD_GIT_IS_DIRTY=${build_gitDirty} -DBUILD_GIT_DATETIME=\"${build_gitDateTime}\" -DBUILD_RAW_DATETIME=\"${build_rawDateTime}\" -DBUILD_GIT_SHORT_SHA=\"${build_gitShortSha}\" -DBUILD_GIT_SHA=\"${build_gitSha}\" -DBUILD_GIT_TAG=\"${build_gitTag}\"
CFLAGS_VERSION+=-DBUILD_PLATFORM=\"${build_platform}\" -DBUILD_OS=\"${build_os}\" -DBUILD_OS_ID=\"${build_os_id}\" -DBUILD_ARCH=\"${build_arch}\" -DBUILD_ARCH_BITS=\"${build_arch_bits}\"

# time_t is 64 bit on some 32-bit targets (musl, Debian/Ubuntu armhf since 2024) while long is 32 bit,
# then the printf format PRIuTIME has to be "llu". Ask the compiler instead of guessing from the distro and the machine name:
# uname -m says aarch64 inside a 32-bit container on a 64-bit ARM kernel, which broke the native armv7 build.
ifneq ($(PLATFORM),windows)
ifeq ($(shell printf 'int main(void) { return 0; }\n' | $(CC) -x c -c -o /dev/null - 2>/dev/null && echo ok),)
$(warning cannot run "$(CC)" to check the size of time_t, assuming a 64 bit time_t on a 32 bit target)
endif
ifeq ($(shell printf '\043include <time.h>\n_Static_assert(sizeof(time_t) == sizeof(long), "");\n' | $(CC) -x c -c -o /dev/null - 2>/dev/null && echo long),)
CFLAGS_VERSION+=-DBUILD_PRIuTIME_LLU=1
endif
endif

# NOTE (issue #311): AddressSanitizer on aarch64 aborts at startup with
#   CHECK failed: sanitizer_allocator_primary64.h:131 "((kSpaceBeg)) == (...)" (0x500000000000, 0xfffffffffffffff4)
# when libasan cannot mmap its fixed 64-bit allocator region. TWO triggers cause it:
#   (1) QEMU-user emulation / small-VA kernels, whose constrained address space cannot
#       hold the mapping -- this is why the CI cross-built-under-qemu failed; and
#   (2) high-entropy ASLR (vm.mmap_rnd_bits=32 on recent kernels) colliding with the
#       allocator base -- this also happens on NATIVE arm64 hardware, probabilistically.
# Passing -DSANITIZER_CAN_USE_ALLOCATOR64=0 in CFLAGS here has NO effect: that define
# only matters when libasan itself is compiled, not the application.
# Fixes: build/test aarch64 on NATIVE arm64 runners (kills trigger 1) and lower ASLR to
# vm.mmap_rnd_bits=28 in CI (kills trigger 2) -- see publish_docker_matrix_base.yml.
# libasan from LLVM 17+ (GCC 14+) moved its allocator base 0x600000000000 -> 0x500000000000
# to tolerate 32-bit ASLR, so a current base image needs no extra workaround; GCC <=13 does.

build_version:=vX.X.X
build_gitTagPrefix:=$(firstword $(subst _, ,$(build_gitTag)))
ifeq ($(build_gitTagPrefix),tc)
	build_version:=$(subst ${build_gitTagPrefix}_,,${build_gitTag})
	CFLAGS_VERSION+=-DBUILD_VERSION=\"${build_version}\"
endif
# release candidates: rc_v0.7.1 -> v0.7.1-rc, rc_v0.7.1-1 -> v0.7.1-rc1, rc_v0.7.1-rc0 stays as it is
ifeq ($(build_gitTagPrefix),rc)
	build_version:=$(shell echo '$(build_gitTag)' | sed -E 's/^rc_//; s/^(v[0-9.]+)$$/\1-rc/; s/^(v[0-9.]+)-([0-9]+)$$/\1-rc\2/')
	CFLAGS_VERSION+=-DBUILD_VERSION=\"${build_version}\"
endif

WEB_GIT_DIRTY ?= 1
WEB_GIT_BUILD_TIME ?= unknown
WEB_GIT_SHORT_SHA ?= unknown
WEB_GIT_SHA ?= unknown
WEB_GIT_TAG ?= unknown
web_gitDirty:=${shell cd $(WEB_SRC_DIR) && git diff --quiet 2>/dev/null && echo '0' || echo $(WEB_GIT_DIRTY)}
web_gitDateTime:="${shell cd $(WEB_SRC_DIR) && git log -1 --format=%ai 2>/dev/null || echo $(WEB_GIT_BUILD_TIME)}"
web_gitShortSha:=${shell cd $(WEB_SRC_DIR) && git rev-parse --short HEAD 2>/dev/null || echo $(WEB_GIT_SHORT_SHA)}
web_gitSha:=${shell cd $(WEB_SRC_DIR) && git rev-parse HEAD 2>/dev/null || echo $(WEB_GIT_SHA)}
web_gitTag:=${shell cd $(WEB_SRC_DIR) && git describe --tags --exact-match $(web_gitSha) 2>/dev/null || echo $(WEB_GIT_TAG)}
web_gitTagPrefix:=$(firstword $(subst _, ,$(web_gitTag)))
web_version:=vX.X.X
CFLAGS_VERSION+=-DWEB_GIT_IS_DIRTY=${web_gitDirty} -DWEB_GIT_DATETIME=\"${web_gitDateTime}\" -DWEB_RAW_DATETIME=\"${web_rawDateTime}\" -DWEB_GIT_SHORT_SHA=\"${web_gitShortSha}\" -DWEB_GIT_SHA=\"${web_gitSha}\" -DWEB_GIT_TAG=\"${web_gitTag}\"
ifeq ($(web_gitTagPrefix),tcw)
	web_version:=$(subst ${web_gitTagPrefix}_,,${web_gitTag})
	CFLAGS_VERSION+=-DWEB_VERSION=\"${web_version}\"
endif

ifeq ($(OS),Windows_NT)
	SHELL       = cmd.exe
	ECHO        = echo
	MKDIR       = mkdir
	RM          = del
	RM_R        = rd /S /Q
	CP          = copy
	CP_R        = xcopy /E /I
	TO_TRASH    = >NUL 2>NUL
	# special assignment to have only the backslash in the variable
	SEP         = \$(strip)
else
	MKDIR       = mkdir -p
	ECHO        = echo -e
	RM          = rm -f
	RM_R        = rm -rf
	CP          = cp
	CP_R        = cp -r
	TO_TRASH    = >/dev/null 2>&1
	SEP         = /
endif


ifeq ($(PLATFORM),linux)
	EXEC_EXT       =
	LINK_OUT_OPT   = -o $@
	CC_OUT_OPT     = -o
	CC_IN_OPT      = -c
	OBJ_EXT        = $(OBJ_EXT)
	LINK_LO_OPT    = @$(LINK_LO_FILE)
	CC            ?= gcc
	LD             = $(CC)
	OBJ_EXT        = .o
endif

ifeq ($(PLATFORM),windows)
	EXEC_EXT       = .exe
	LINK_OUT_OPT   = /OUT:$@
	CC_OUT_OPT     = /Fo
	CC_IN_OPT      = /c
	OBJ_EXT        = .obj
	LINK_LO_OPT    = $(OBJECTS)
	OBJ_EXT        = .obj
	CPU            = x64
	ifeq ($(VCToolsVersion),)
		$(info )
		$(info   You selected windows mode, but MSVCs vcvars.bat was not started yet. )
		$(info )
		$(error   Aborting)
	endif
	CC = cl.exe
	LD = link.exe
	LFLAGS += /LIBPATH:"$(WindowsSdkDir)lib\$(WindowsSDKLibVersion)\um\$(VSCMD_ARG_TGT_ARCH)"
	LFLAGS += /LIBPATH:"$(WindowsSdkDir)lib\$(WindowsSDKLibVersion)\ucrt\$(VSCMD_ARG_TGT_ARCH)"
	LFLAGS += /LIBPATH:"$(VCToolsInstallDir)lib\$(VSCMD_ARG_TGT_ARCH)"
endif

## posix/linux specific headers/sources
HEADERS_linux =
INCLUDES_linux =
SOURCES_linux = \
	src/platform/platform_$(PLATFORM).c \
	src/cyclone/common/os_port_posix.c \
	cyclone/common/fs_port_posix.c
CFLAGS_linux += -Wall
ifneq ($(NO_WARN_FAIL),1)
	CFLAGS_linux += -Werror -Wno-error=format-overflow -Wno-error=stringop-truncation -Wno-error=maybe-uninitialized -Wno-error=stringop-overflow= -Wno-error=cpp
endif
CFLAGS_linux += -ggdb
CFLAGS_linux += -DFFMPEG_DECODING
LFLAGS_linux += -pthread -lm

ifeq ($(NO_SANITIZERS),2)
# Workaround for broken libasan (disable it for now)
	LFLAGS_linux += -Wl,--no-as-needed -lm -Wl,--as-needed
else ifneq ($(NO_SANITIZERS),1)
# for now enable extensive error checking
# Add flags for extensive error checking if NO_SANITIZERS is not set to 1
	CFLAGS_linux += -fsanitize=undefined -fsanitize=address -fno-omit-frame-pointer
	LFLAGS_linux += -fsanitize=undefined -fsanitize=address -static-libasan
endif


CFLAGS_linux += $(OPTI_LEVEL)

## win32 specific headers/sources
HEADERS_windows =
INCLUDES_windows = \
	-Isrc/platform/
SOURCES_windows = \
	src/platform/platform_$(PLATFORM).c\
	src/cyclone/common/os_port_windows.c \
	src/platform/fs_port_windows.c \
	src/platform/getopt.c
LFLAGS_windows = /DEBUG:FULL
CFLAGS_windows = /DEBUG:FULL /Zi /nologo -DWIN32 /D_UNICODE
CFLAGS_windows += -DFFMPEG_DECODING


## generic headers/sources
INCLUDES = \
	-Iinclude \
	-Iinclude/protobuf-c \
	-Isrc/proto \
	-Isrc/cyclone/common \
	-Isrc/cyclone/cyclone_tcp \
	-Icyclone/common \
	-Icyclone/cyclone_ssl \
	-Icyclone/cyclone_ssl/tls \
	-Icyclone/cyclone_ssl/tls13 \
	-Icyclone/cyclone_ssl/dtls \
	-Icyclone/cyclone_ssl/dtls13 \
	-Icyclone/cyclone_tcp \
	-Icyclone/cyclone_crypto \
	-Icyclone/cyclone_crypto/pkix \
	-Icyclone/cyclone_crypto/pkc \
	-Icyclone/cyclone_crypto/rng \
	-IcJSON \
	-Ifat/source \
	-Iogg/include \
	-Iogg/src \
	-Iopus/include \
	-Iopus/celt \
	-Iopus/silk \
	-Iopus/silk/float

SOURCES = \
	$(wildcard $(SRC_DIR)/*.c) \
	$(wildcard $(SRC_DIR)/proto/*.c) \
	$(CYCLONE_SOURCES) \
	$(LIBOPUS_SOURCES) \
	$(LIBOGG_SOURCES) \
	$(CJSON_SOURCES) \
	$(FAT_SOURCES)

HEADERS = \
	$(wildcard include/*.h) \
	$(CYCLONE_HEADERS) \
	$(LIBOPUS_HEADERS) \
	$(LIBOGG_HEADERS) \
	$(CJSON_HEADERS) \
	$(FAT_HEADERS)


#
# merge the platform specifics here
#
SOURCES   += $(SOURCES_$(PLATFORM))
HEADERS   += $(HEADERS_$(PLATFORM))
INCLUDES  += $(INCLUDES_$(PLATFORM))
CFLAGS    += $(CFLAGS_$(PLATFORM))
LFLAGS    += $(LFLAGS_$(PLATFORM))

FAT_SOURCES = \
	fat/source/ff.c \
	fat/source/ffsystem.c \
	fat/source/ffunicode.c

FAT_HEADERS =\
	fat/source/ff.h

CJSON_SOURCES = \
	cJSON/cJSON.c \
	cJSON/cJSON_Utils.c

CJSON_HEADERS = \
	cJSON/cJSON.h \
	cJSON/cJSON_Utils.h

LIBOGG_SOURCES = \
	ogg/src/framing.c \
	ogg/src/bitwise.c \

include opus/silk_sources.mk
include opus/celt_sources.mk
include opus/opus_sources.mk
include opus/silk_headers.mk
include opus/celt_headers.mk
include opus/opus_headers.mk

LIBOPUS_SOURCES = \
	$(addprefix opus/,$(SILK_SOURCES)) \
	$(addprefix opus/,$(SILK_SOURCES_FLOAT)) \
	$(addprefix opus/,$(CELT_SOURCES)) \
	$(addprefix opus/,$(OPUS_SOURCES)) \
	$(addprefix opus/,$(OPUS_SOURCES_FLOAT))

LIBOPUS_SOURCES := \
	$(filter-out \
	opus/src/repacketizer.c \
	, $(LIBOPUS_SOURCES))

LIBOPUS_SOURCES += \
	src/opus/src/repacketizer.c

LIBOPUS_HEADERS = \
	$(addprefix opus/,$(SILK_HEAD)) \
	$(addprefix opus/,$(CELT_HEAD)) \
	$(addprefix opus/,$(OPUS_HEAD)) \

CYCLONE_SOURCES = \
	cyclone/common/cpu_endian.c \
	cyclone/common/date_time.c \
	cyclone/common/debug.c \
	cyclone/common/path.c \
	cyclone/common/str.c \
	cyclone/cyclone_tcp/http/mime.c \
	cyclone/cyclone_tcp/http/http_client.c \
	cyclone/cyclone_tcp/http/http_client_misc.c \
	cyclone/cyclone_tcp/http/http_client_transport.c \
	cyclone/cyclone_tcp/http/http_common.c \
	cyclone/cyclone_tcp/http/http_server.c \
	cyclone/cyclone_tcp/http/http_server_misc.c \
	cyclone/cyclone_tcp/mqtt/mqtt_client.c \
	cyclone/cyclone_tcp/mqtt/mqtt_client_packet.c \
	cyclone/cyclone_tcp/mqtt/mqtt_client_misc.c \
	cyclone/cyclone_ssl/tls/tls.c \
	cyclone/cyclone_ssl/tls/tls_cipher_suites.c \
	cyclone/cyclone_ssl/tls/tls_handshake.c \
	cyclone/cyclone_ssl/tls/tls_client.c \
	cyclone/cyclone_ssl/tls/tls_client_fsm.c \
	cyclone/cyclone_ssl/tls/tls_client_extensions.c \
	cyclone/cyclone_ssl/tls/tls_client_misc.c \
	cyclone/cyclone_ssl/tls/tls_server.c \
	cyclone/cyclone_ssl/tls/tls_server_fsm.c \
	cyclone/cyclone_ssl/tls/tls_server_extensions.c \
	cyclone/cyclone_ssl/tls/tls_server_misc.c \
	cyclone/cyclone_ssl/tls/tls_common.c \
	cyclone/cyclone_ssl/tls/tls_extensions.c \
	cyclone/cyclone_ssl/tls/tls_certificate.c \
	cyclone/cyclone_ssl/tls/tls_sign_generate.c \
	cyclone/cyclone_ssl/tls/tls_sign_misc.c \
	cyclone/cyclone_ssl/tls/tls_sign_verify.c \
	cyclone/cyclone_ssl/tls/tls_key_material.c \
	cyclone/cyclone_ssl/tls/tls_transcript_hash.c \
	cyclone/cyclone_ssl/tls/tls_cache.c \
	cyclone/cyclone_ssl/tls/tls_ticket.c \
	cyclone/cyclone_ssl/tls/tls_ffdhe.c \
	cyclone/cyclone_ssl/tls/tls_record.c \
	cyclone/cyclone_ssl/tls/tls_record_encrypt.c \
	cyclone/cyclone_ssl/tls/tls_record_decrypt.c \
	cyclone/cyclone_ssl/tls/tls_misc.c \
	cyclone/cyclone_crypto/hash/sha1.c \
	cyclone/cyclone_crypto/hash/sha256.c \
	cyclone/cyclone_crypto/hash/sha384.c \
	cyclone/cyclone_crypto/hash/sha512.c \
	cyclone/cyclone_crypto/mac/hmac.c \
	cyclone/cyclone_crypto/cipher/aes.c \
	cyclone/cyclone_crypto/cipher_modes/cbc.c \
	cyclone/cyclone_crypto/aead/ccm.c \
	cyclone/cyclone_crypto/aead/gcm.c \
	cyclone/cyclone_crypto/xof/keccak.c \
	cyclone/cyclone_crypto/xof/shake.c \
	cyclone/cyclone_crypto/pkc/dh.c \
	cyclone/cyclone_crypto/pkc/rsa.c \
	cyclone/cyclone_crypto/pkc/dsa.c \
	cyclone/cyclone_crypto/ecc/ec.c \
	cyclone/cyclone_crypto/ecc/ec_curves.c \
	cyclone/cyclone_crypto/ecc/ecdh.c \
	cyclone/cyclone_crypto/ecc/ecdsa.c \
	cyclone/cyclone_crypto/ecc/eddsa.c \
	cyclone/cyclone_crypto/encoding/base64.c \
	cyclone/cyclone_crypto/encoding/asn1.c \
	cyclone/cyclone_crypto/encoding/oid.c \
	cyclone/cyclone_crypto/pkix/pem_import.c \
	cyclone/cyclone_crypto/pkix/pem_export.c \
	cyclone/cyclone_crypto/pkix/pem_common.c \
	cyclone/cyclone_crypto/pkix/pem_decrypt.c \
	cyclone/cyclone_crypto/pkix/pkcs8_key_parse.c \
	cyclone/cyclone_crypto/pkix/pkcs8_key_format.c \
	cyclone/cyclone_crypto/pkix/x509_key_format.c \
	cyclone/cyclone_crypto/pkix/x509_key_parse.c \
	cyclone/cyclone_crypto/pkix/x509_cert_parse.c \
	cyclone/cyclone_crypto/pkix/x509_cert_ext_parse.c \
	cyclone/cyclone_crypto/pkix/x509_cert_validate.c \
	cyclone/cyclone_crypto/pkix/x509_cert_create.c \
	cyclone/cyclone_crypto/pkix/x509_cert_format.c \
	cyclone/cyclone_crypto/pkix/x509_cert_ext_format.c \
	cyclone/cyclone_crypto/pkix/x509_crl_parse.c \
	cyclone/cyclone_crypto/pkix/x509_crl_validate.c \
	cyclone/cyclone_crypto/pkix/x509_crl_ext_parse.c \
	cyclone/cyclone_crypto/pkix/x509_common.c \
	cyclone/cyclone_crypto/pkix/x509_sign_verify.c \
	cyclone/cyclone_crypto/pkix/x509_sign_parse.c \
	cyclone/cyclone_crypto/pkix/x509_sign_generate.c \
	cyclone/cyclone_crypto/pkix/x509_sign_format.c \
	cyclone/cyclone_crypto/kdf/hkdf.c \
	cyclone/cyclone_crypto/rng/hmac_drbg.c \
	cyclone/cyclone_crypto/mpi/mpi.c \
	cyclone/cyclone_crypto/mpi/mpi_misc.c \
	cyclone/cyclone_crypto/ecc/ec_misc.c \
	cyclone/cyclone_crypto/kdf/tls_kdf.c \
	cyclone/cyclone_crypto/pkc/rsa_misc.c \
	cyclone/cyclone_crypto/pkix/pem_key_import.c \
	cyclone/cyclone_crypto/pkix/pem_key_export.c \
	cyclone/cyclone_tcp/mqtt/mqtt_client_transport.c

# remove cyclone sources for which modifications exist
CYCLONE_SOURCES := $(filter-out \
	cyclone/cyclone_tcp/http/http_client_transport.c \
	cyclone/cyclone_tcp/http/http_server.c \
	cyclone/cyclone_tcp/http/http_server_misc.c \
	, $(CYCLONE_SOURCES))

# and add modified ones
CYCLONE_SOURCES += \
	src/cyclone/cyclone_tcp/http/http_client_transport.c \
	src/cyclone/cyclone_tcp/http/http_server.c \
	src/cyclone/cyclone_tcp/http/http_server_misc.c

CFLAGS += -D GPL_LICENSE_TERMS_ACCEPTED
CFLAGS += -D TRACE_NOPATH_FILE
CFLAGS += -D HTTP_SERVER_MAX_CONNECTIONS=32
CFLAGS += ${CFLAGS_VERSION}
CFLAGS += $(INCLUDES)

# for opus encoder
CFLAGS += -DUSE_ALLOCA -DOPUS_BUILD
CFLAGS_linux += -Wno-error=stringop-overflow= -Wno-error=stringop-overread

THIS_MAKEFILE := $(lastword $(MAKEFILE_LIST))

# Location of your .proto files
PROTO_DIR := proto
PROTO_GEN_DIR := src/proto

# Find all .proto files in the PROTO_DIR directory
PROTO_FILES := $(wildcard $(PROTO_DIR)/*.proto)

# Get the corresponding .c and .h filenames
PROTO_C_FILES := $(patsubst $(PROTO_DIR)/%.proto, $(PROTO_GEN_DIR)/$(PROTO_DIR)/%.pb-c.c, $(PROTO_FILES))
PROTO_H_FILES := $(patsubst $(PROTO_DIR)/%.proto, $(PROTO_GEN_DIR)/$(PROTO_DIR)/%.pb-c.h, $(PROTO_FILES))

# Rule to build .c files from .proto files
$(PROTO_GEN_DIR)/$(PROTO_DIR)/%.pb-c.c $(PROTO_GEN_DIR)/$(PROTO_DIR)/%.pb-c.h: $(PROTO_DIR)/%.proto
	$(QUIET)$(ECHO) '[${GREEN}PROTO${NC} ] ${CYAN}$<${NC}'
	$(QUIET)protoc-c --c_out=$(PROTO_GEN_DIR) $<

SOURCES += $(PROTO_C_FILES)
HEADERS += $(PROTO_H_FILES)
# Do not add PROTO_C_FILES/PROTO_H_FILES to CLEAN_FILES because they are tracked in git;
# deleting them in 'make clean' causes git diff to report the repo as dirty during preinstall/build.

.PHONY: proto
proto:
	$(QUIET)$(ECHO) '[${GREEN}PROTO${NC} ] Regenerating protobuf files...'
	$(QUIET)$(RM) $(PROTO_C_FILES) $(PROTO_H_FILES)
	$(QUIET)$(MAKE) --no-print-directory $(PROTO_C_FILES) $(PROTO_H_FILES)


OBJECTS = $(foreach C,$(SOURCES),$(addprefix $(OBJ_DIR)/,$(C:.c=$(OBJ_EXT))))
CLEAN_FILES += $(OBJECTS) $(LINK_LO_FILE)

ifeq ($(OS),Windows_NT)
	CYAN=
	RED=
	YELLOW=
	GREEN=
	NC=
else
	CYAN=\033[0;36m
	RED=\033[0;31m
	YELLOW=\033[0;33m
	GREEN=\033[0;32m
	NC=\033[0m
endif

ifeq ($(VERBOSE),1)
	QUIET=
else
	QUIET=@
endif

all: check_dependencies submodules web build

echo_info:
	$(QUIET)$(ECHO) '[ ${GREEN}PLAT${NC} ] ${CYAN}$(build_platform)${NC}'
	$(QUIET)$(ECHO) '[ ${GREEN}OSID${NC} ] ${CYAN}$(build_os_id)${NC}'
	$(QUIET)$(ECHO) '[ ${GREEN}ARCH${NC} ] ${CYAN}$(build_arch)${NC}'
	$(QUIET)$(ECHO) '[ ${GREEN}BITS${NC} ] ${CYAN}$(build_arch_bits)${NC}'
	$(QUIET)$(ECHO) '[ ${GREEN}VERN${NC} ] ${CYAN}$(build_version) ($(build_gitSha)$(if $(filter 1,$(build_gitDirty)),-dirty))${NC}'
	$(QUIET)$(ECHO) '[ ${GREEN}WVER${NC} ] ${CYAN}$(web_version) ($(web_gitSha)$(if $(filter 1,$(web_gitDirty)),-dirty))${NC}'

.PHONY: test_git_version
test_git_version: echo_info
	$(QUIET)failed=0; \
	if [ "$(build_gitSha)" = "unknown" ] || [ -z "$(build_gitSha)" ]; then \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Invalid build_gitSha version data!${NC}'; \
		failed=1; \
	fi; \
	if [ "$(web_gitSha)" = "unknown" ] || [ -z "$(web_gitSha)" ]; then \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Invalid web_gitSha version data!${NC}'; \
		failed=1; \
	fi; \
	if [ "$(build_gitDirty)" != "0" ]; then \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Git repository is dirty!${NC}'; \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Dirty files in parent repository:${NC}'; \
		git status --porcelain || true; \
		failed=1; \
	fi; \
	if [ "$(web_gitDirty)" != "0" ]; then \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Web submodule repository is dirty!${NC}'; \
		$(ECHO) '[  ${RED}ERR${NC}  ] ${RED}Dirty files in web submodule:${NC}'; \
		git -C $(WEB_SRC_DIR) status --porcelain || true; \
		failed=1; \
	fi; \
	if [ "$$failed" -ne 0 ]; then \
		exit 1; \
	fi
	$(QUIET)$(ECHO) '[ ${GREEN}TEST${NC} ] ${CYAN}Git version data is valid!${NC}'

build: echo_info $(EXECUTABLE)

ifeq ($(OS),Windows_NT)
.PHONY: check_dependencies
check_dependencies:
else
.PHONY: check_dependencies
check_dependencies:
	@which protoc-c >/dev/null || ($(ECHO) '${RED}Error:${NC} protoc-c not found. Install it using:' && \
	$(ECHO) '  ${CYAN}Ubuntu/Debian:${NC} sudo apt-get install protobuf-c-compiler' && \
	$(ECHO) '  ${CYAN}Alpine:${NC} apk add protobuf' && exit 1)
	@which gcc >/dev/null || ($(ECHO) '${RED}Error:${NC} gcc not found. Install it using:' && \
	$(ECHO) '  ${CYAN}Ubuntu/Debian:${NC} sudo apt-get install gcc' && \
	$(ECHO) '  ${CYAN}Alpine:${NC} apk add gcc' && exit 1)
	@which openssl >/dev/null || ($(ECHO) '${YELLOW}Warning:${NC} openssl not found, required for generating certificates. Install it using:' && \
	$(ECHO) '  ${CYAN}Ubuntu/Debian:${NC} sudo apt-get install openssl' && \
	$(ECHO) '  ${CYAN}Alpine:${NC} apk add openssl')
	@which faketime >/dev/null || ($(ECHO) '${YELLOW}Warning:${NC} faketime not found, required for generating certificates. Install it using:' && \
	$(ECHO) '  ${CYAN}Ubuntu/Debian:${NC} sudo apt-get install faketime' && \
	$(ECHO) '  ${CYAN}Alpine:${NC} apk add faketime')
	@which npm >/dev/null || ($(ECHO) '${YELLOW}Warning:${NC} npm not found, required for building the teddycloud_web. Install it using:' && \
	$(ECHO) '  ${CYAN}Ubuntu/Debian:${NC} sudo apt-get install npm' && \
	$(ECHO) '  ${CYAN}Alpine:${NC} apk add npm')
endif

.PRECIOUS: %/
%/:
	$(info [DIR] creating $@)
	$(shell $(MKDIR) $(subst /,$(SEP),$@) $(TO_TRASH))

.SECONDEXPANSION:
$(LINK_LO_FILE): $(OBJECTS) $(THIS_MAKEFILE) | $$(dir $$@)
	$(file >$@, $(OBJECTS) $(OBJ_ONLY_FILES) )

workdirs: certs/server/ certs/server_tb2/ certs/client/ config/ data/www/ data/content/ data/library/ data/www/web/ data/firmware/ data/cache/
	$(QUIET)$(ECHO) '[ ${YELLOW}DIRS${NC}  ] ${CYAN}$@${NC}'
	$(QUIET)$(CP_R) $(subst /,$(SEP),$(CONTRIB_DIR)/data/www/*) $(subst /,$(SEP),data/www/)

.SECONDEXPANSION:
$(EXECUTABLE): $(LINK_LO_FILE) $(OBJECTS) $(HEADERS) $(THIS_MAKEFILE) workdirs | $$(dir $$@)
	$(QUIET)$(ECHO) '[ ${YELLOW}LINK${NC} ] ${CYAN}$@${NC}'
	$(QUIET)$(LD) $(LFLAGS) $(LINK_LO_OPT) $(LINK_OUT_OPT)

.SECONDEXPANSION:
ifneq ($(PLATFORM),windows)
$(OBJ_DIR)/cyclone/%$(OBJ_EXT): CFLAGS += -Wno-error=discarded-qualifiers -Wno-discarded-qualifiers
$(OBJ_DIR)/src/cyclone/%$(OBJ_EXT): CFLAGS += -Wno-error=discarded-qualifiers -Wno-discarded-qualifiers
endif

# Our src/mpi_prime.c and src/tls_adapter.c replace functions Cyclone defines as weak.
# MSVC has no weak symbols, so rename the Cyclone variants in their own object only.
$(OBJ_DIR)/cyclone/cyclone_ssl/tls/tls_certificate$(OBJ_EXT): CFLAGS += -DtlsParseCertificateList=tlsParseCertificateList_override
$(OBJ_DIR)/cyclone/cyclone_crypto/mpi/mpi$(OBJ_EXT): CFLAGS += -DmpiCheckProbablePrime=mpiCheckProbablePrime_upstream
# src/platform/platform_linux.c creates tasks detached (rebuilt with the Makefile, else an old object clashes)
$(OBJ_DIR)/src/cyclone/common/os_port_posix$(OBJ_EXT): CFLAGS += -DosCreateTask=osCreateTask_upstream
$(OBJ_DIR)/src/cyclone/common/os_port_posix$(OBJ_EXT): $(THIS_MAKEFILE)
ifneq ($(PLATFORM),windows)
# was #pragma GCC optimize("O3") in the patched mpi.c
$(OBJ_DIR)/cyclone/cyclone_crypto/mpi/mpi$(OBJ_EXT): CFLAGS += -O3
$(OBJ_DIR)/src/mpi_prime$(OBJ_EXT): CFLAGS += -O3
endif

$(OBJ_DIR)/%$(OBJ_EXT): %.c $(HEADERS) $(THIS_MAKEFILE) | $$(dir $$@)
	$(QUIET)$(ECHO) '[ ${GREEN}CC${NC}   ] ${CYAN}$<${NC}'
	$(QUIET)$(CC) $(CFLAGS) $(CC_IN_OPT) $< $(CC_OUT_OPT)$@

# WASM encoder build target
.PHONY: wasm

# Common sources for TAF encoder
TAF_ENCODER_SOURCES = \
	wasm/taf_encoder_minimal.c \
	wasm/sha1_standalone.c \
	src/proto/proto/toniebox.pb.taf-header.pb-c.c \
	src/proto/protobuf-c.c \
	$(LIBOPUS_SOURCES) \
	$(LIBOGG_SOURCES)

# Common include paths for TAF encoder
TAF_ENCODER_INCLUDES = \
	-Isrc/proto \
	-Iinclude/protobuf-c \
	-Iwasm/include \
	-Iinclude \
	-Iogg/include \
	-Iogg/src \
	-Iopus/include \
	-Iopus/celt \
	-Iopus/silk \
	-Iopus/silk/float

# Common compiler flags for TAF encoder
TAF_ENCODER_CFLAGS = \
	-DOPUS_BUILD \
	-DHAVE_LRINT \
	-DHAVE_LRINTF \
	-DFLOATING_POINT \
	-DUSE_ALLOCA \
	-DGPL_LICENSE_TERMS_ACCEPTED

wasm:
	$(QUIET)$(ECHO) '[ ${GREEN}WASM${NC} ] Building WebAssembly TAF encoder'
	mkdir -p $(WEB_SRC_DIR)/public/wasm/
	@if [ ! -f emsdk/emsdk_env.sh ]; then \
		echo '[ ${RED}ERR${NC}  ] emsdk not found in emsdk/. Did you run git submodule update --init?'; \
		exit 1; \
	fi; \
	if [ ! -d emsdk/upstream/emscripten ]; then \
		echo '[ ${GREEN}WASM${NC} ] Installing emsdk latest...'; \
		cd emsdk && ./emsdk install latest && ./emsdk activate latest && cd ..; \
	fi; \
	cd emsdk && . ./emsdk_env.sh >/dev/null 2>&1 && cd ..; \
	echo '[ ${GREEN}WASM${NC} ] Compiling minimal TAF encoder...'; \
	emcc \
		$(TAF_ENCODER_SOURCES) \
		$(TAF_ENCODER_INCLUDES) \
		$(TAF_ENCODER_CFLAGS) \
		-O3 \
		-s WASM=1 \
		-s EXPORTED_FUNCTIONS='["_taf_encoder_create","_taf_encoder_encode","_taf_encoder_new_chapter","_taf_encoder_finalize","_taf_encoder_get_buffer","_taf_encoder_get_size","_taf_encoder_free","_malloc","_free"]' \
		-s EXPORTED_RUNTIME_METHODS='["ccall","cwrap","getValue","setValue","HEAP16","HEAPU8"]' \
		-s ALLOW_MEMORY_GROWTH=1 \
		-s INITIAL_MEMORY=33554432 \
		-s MAXIMUM_MEMORY=2147483648 \
		-s STACK_SIZE=1048576 \
		-s STACK_OVERFLOW_CHECK=2 \
		-s MODULARIZE=1 \
		-s EXPORT_NAME='createTafEncoder' \
		-s ENVIRONMENT='web' \
		-s ASSERTIONS=1 \
		-s SAFE_HEAP=1 \
		-DWASM_BUILD \
		-o $(WEB_SRC_DIR)/public/wasm/taf_encoder.js
	$(QUIET)$(ECHO) '[ ${GREEN}WASM${NC} ] Build complete'
	$(QUIET)ls -lh $(WEB_SRC_DIR)/public/wasm/taf_encoder.*

# Debugging
# -g -gsource-map

wasm_test:
	$(QUIET)$(ECHO) '[ ${GREEN}WASM${NC} ] Building native TAF encoder test for debugging...'
#	$(QUIET)$(CC) -fsanitize=undefined -fsanitize=address -static-libasan
	$(QUIET)$(CC) -g -Og \
		wasm/taf_encoder_test.c \
		$(TAF_ENCODER_SOURCES) \
		$(TAF_ENCODER_INCLUDES) \
		$(TAF_ENCODER_CFLAGS) \
		-lm \
		-o wasm/taf_encoder_test
	$(QUIET)$(ECHO) '[ ${GREEN}WASM${NC} ] Native test binary: wasm/taf_encoder_test'

clean:
	$(QUIET)$(ECHO) '[${GREEN}CLEAN${NC} ] Deleting output files...'
	$(QUIET)$(RM) $(subst /,$(SEP),$(EXECUTABLE))
	$(QUIET)$(RM) $(foreach O,$(CLEAN_FILES),$(subst /,$(SEP),$(O)) )

.PHONY: submodules
submodules:
	$(QUIET)git submodule init
	$(QUIET)git submodule update

# clean must be finished before the build starts, which a plain prerequisite list does not
# guarantee with make -j (clean would delete objects and generated files while they are used)
preinstall: $(INSTALL_DIR)/ $(PREINSTALL_DIR)/
	$(QUIET)$(MAKE) --no-print-directory clean
	$(QUIET)$(MAKE) --no-print-directory build web_copy
	$(QUIET)$(ECHO) '[ ${GREEN}PRE${NC}  ] Preinstall'
	$(QUIET)$(CP) $(BIN_DIR)/* $(PREINSTALL_DIR)/
	$(QUIET)$(CP_R) $(subst /,$(SEP),$(CONTRIB_DIR)/*) $(subst /,$(SEP),$(PREINSTALL_DIR)/)
	$(QUIET)$(CP) $(CONTRIB_DIR)/$(WEB_DIR)/web_version.json $(PREINSTALL_DIR)/web_version.json
	$(QUIET)cd $(PREINSTALL_DIR)/ \
		&& find . -name ".gitkeep" -type f -delete \
		&& cd -

ifeq ($(OS),Windows_NT)
web:
web_copy:
else
web_version:

web_clean:
	$(QUIET)$(ECHO) '[ ${GREEN}WEB${NC}  ] Clean TeddyCloud Web'
	$(RM_R) $(CONTRIB_DIR)/$(WEB_DIR)

web: web_clean
	$(QUIET)$(ECHO) '[ ${GREEN}WEB${NC}  ] Build TeddyCloud Web'
	$(QUIET) $(MKDIR) $(CONTRIB_DIR)/$(WEB_DIR)/
	$(QUIET)cd $(WEB_SRC_DIR) \
		&& PATH="/usr/local/bin:/usr/bin:/bin:$$PATH" npm install \
		&& PATH="/usr/local/bin:/usr/bin:/bin:$$PATH" npm run build \
		&& $(CP_R) $(WEB_BUILD_DIR)/* ../$(CONTRIB_DIR)/$(WEB_DIR)/ \
		&& cd -
	$(QUIET)$(ECHO) '[ ${GREEN}WEB${NC}  ] Generate TeddyCloud Web version info'
	$(QUIET)echo "{" > $(CONTRIB_DIR)/$(WEB_DIR)/web_version.json
	$(QUIET)$(foreach var,$(.VARIABLES), \
		$(if $(filter web_%,$(var)), \
			(echo '  "$(var)": "'${$(var)}'",';) >> $(CONTRIB_DIR)/$(WEB_DIR)/web_version.json; \
		) \
	)
	$(QUIET)printf '  "_eof":""\n}\n' >> $(CONTRIB_DIR)/$(WEB_DIR)/web_version.json
	$(QUIET)cat $(CONTRIB_DIR)/$(WEB_DIR)/web_version.json


web_copy:
	$(QUIET)$(ECHO) '[ ${GREEN}WEB${NC}  ] Copy TeddyCloud Web'
	$(QUIET) $(MKDIR) $(PREINSTALL_DIR)/$(WEB_DIR)/
	$(QUIET) $(CP_R) $(CONTRIB_DIR)/$(WEB_DIR)/* $(PREINSTALL_DIR)/$(WEB_DIR)/
endif

zip: preinstall
	$(QUIET)$(ECHO) '[ ${GREEN}ZIP${NC}  ] Create release zip'
	$(QUIET) $(MKDIR) $(ZIP_DIR)/
	cd $(PREINSTALL_DIR)/ \
		&& zip -r ../../$(ZIP_DIR)/release.zip * \
		&& cd -

scan-build: clean
	$(MKDIR) report
	scan-build -o report make -j

.PHONY: auto
auto:
	$(QUIET)$(ECHO) 'Entering ${CYAN}auto rebuild mode${NC}. Press Ctrl-C to exit.'
	$(QUIET)$(ECHO) '[ ${CYAN}AUTO${NC} ] Clean up'
	$(QUIET)screen -ls | grep teddycloud_auto | awk '{print $$1}' | xargs -I % screen -X -S % quit
	$(QUIET)$(ECHO) '[ ${CYAN}AUTO${NC} ] Build'
	$(QUIET)screen -S teddycloud_auto -dm
	$(QUIET)screen -S teddycloud_auto -X screen bash -c 'valgrind $(EXECUTABLE); exec sh'
	$(QUIET)last_build_time=$$(date +%s); \
	while true; do \
		modified_time=$$(stat -c "%Y" $(SOURCES) $(HEADERS) $(PROTO_FILES) $(THIS_MAKEFILE) | sort -r | head -n 1); \
		if [ "$$modified_time" -gt "$$last_build_time" ]; then \
			screen -S teddycloud_auto -X stuff "^C"; \
			make --no-print-directory -j || echo; \
			last_build_time=$$(date +%s); \
			screen -S teddycloud_auto -X screen bash -c 'valgrind $(EXECUTABLE); exec sh'; \
		fi; \
		sleep 1; \
	done;

.PHONY: cppcheck

# Run cppcheck for static code analysis
cppcheck:
	$(QUIET)$(ECHO)  "[ ${CYAN}CHK${NC} ] Running cppcheck"
	cppcheck -j6 --enable=all --inconclusive --std=c99 --language=c --platform=unspecified --report-progress --suppress=missingIncludeSystem --xml --output-file=cppcheck.xml $(wildcard $(SRC_DIR)/*.c) $(INCLUDES) -D GPL_LICENSE_TERMS_ACCEPTED -D TRACE_NOPATH_FILE
	cppcheck-htmlreport --file=cppcheck.xml --report-dir=cppcheck

# Dev sandbox: local run with mock data (Docker or native)
TEST_DATA_DST = dev-sandbox/run
DEV_SANDBOX_NATIVE_PID = dev-sandbox/.teddycloud-native.pid

.PHONY: dev-sandbox-setup dev-sandbox-up dev-sandbox-down dev-sandbox-sync-web dev-sandbox-restart
dev-sandbox-setup:
	$(QUIET)bash dev-sandbox/setup.sh

dev-sandbox-up: build web
	$(QUIET)if [ ! -d $(TEST_DATA_DST)/config ]; then $(MAKE) dev-sandbox-setup; fi
	$(QUIET)if command -v docker >/dev/null 2>&1; then \
		$(ECHO) "[ ${CYAN}DEV${NC}   ] Start dev-sandbox (Docker)"; \
		cd dev-sandbox && docker compose -f docker-compose.yaml up -d teddycloud; \
	else \
		$(ECHO) "[ ${CYAN}DEV${NC}   ] Start dev-sandbox (native)"; \
		bash dev-sandbox/start-native.sh; \
	fi

dev-sandbox-down:
	$(QUIET)if [ -f $(DEV_SANDBOX_NATIVE_PID) ]; then \
		kill $$(cat $(DEV_SANDBOX_NATIVE_PID)) 2>/dev/null || true; \
		$(RM) $(DEV_SANDBOX_NATIVE_PID); \
	elif command -v docker >/dev/null 2>&1; then \
		cd dev-sandbox && docker compose -f docker-compose.yaml down; \
	fi

dev-sandbox-sync-web:
	$(QUIET)if [ ! -d $(TEST_DATA_DST)/config ]; then $(MAKE) dev-sandbox-setup; fi
	$(QUIET)if [ -d $(CONTRIB_DIR)/$(WEB_DIR) ] && [ -d $(TEST_DATA_DST)/data/www ]; then \
		rm -rf $(TEST_DATA_DST)/data/www/web; \
		$(MKDIR) $(TEST_DATA_DST)/data/www/web; \
		$(CP_R) $(CONTRIB_DIR)/$(WEB_DIR)/. $(TEST_DATA_DST)/data/www/web/; \
	fi

dev-sandbox-restart: dev-sandbox-down
	$(QUIET)$(MAKE) build web && $(MAKE) dev-sandbox-sync-web || ( $(ECHO) "[ ${RED}ERR${NC}  ] Rebuild failed."; exit 1 )
	$(QUIET)if command -v docker >/dev/null 2>&1; then \
		cd dev-sandbox && docker compose -f docker-compose.yaml build --no-cache teddycloud && docker compose -f docker-compose.yaml up -d teddycloud; \
	else \
		$(MAKE) dev-sandbox-up; \
	fi

TEST_C_SRC := $(wildcard tests/c/*.c)
TEST_C_CFLAGS := -I include -I src/cyclone/common -I src/cyclone/cyclone_tcp -I cyclone/common -I cyclone/cyclone_tcp -I cyclone/cyclone_ssl -I cyclone/cyclone_ssl/tls -I cyclone/cyclone_ssl/tls13 -I cyclone/cyclone_crypto -D GPL_LICENSE_TERMS_ACCEPTED -pthread -ffunction-sections

.PHONY: test_c
test_c:
	$(QUIET)$(ECHO) "[ ${CYAN}TEST${NC} ] Build and run C unit tests"
	$(QUIET)mkdir -p $(BIN_DIR)
	$(QUIET)$(CC) $(TEST_C_CFLAGS) -DosCreateTask=osCreateTask_upstream -c -o $(BIN_DIR)/test_c_os_port_posix.o $(SRC_DIR)/cyclone/common/os_port_posix.c
	$(QUIET)$(CC) $(TEST_C_CFLAGS) -O2 -DmpiCheckProbablePrime=mpiCheckProbablePrime_upstream -c -o $(BIN_DIR)/test_c_mpi.o cyclone/cyclone_crypto/mpi/mpi.c
	$(QUIET)$(CC) $(TEST_C_CFLAGS) -Wl,--gc-sections -o $(BIN_DIR)/test_c $(TEST_C_SRC) $(SRC_DIR)/os_ext.c $(SRC_DIR)/str_ext.c $(SRC_DIR)/fs_ext.c cyclone/common/fs_port_posix.c cyclone/common/date_time.c $(SRC_DIR)/esp32_port.c $(SRC_DIR)/platform/platform_linux.c $(BIN_DIR)/test_c_os_port_posix.o $(BIN_DIR)/test_c_mpi.o cyclone/cyclone_crypto/mpi/mpi_misc.c $(SRC_DIR)/mpi_prime.c $(SRC_DIR)/cfw_format.c $(SRC_DIR)/cfw_battery_model.c $(SRC_DIR)/cfw_resume_model.c $(SRC_DIR)/box_cert.c $(SRC_DIR)/zip_writer.c $(SRC_DIR)/error_text.c $(SRC_DIR)/range_ext.c
	$(QUIET)$(BIN_DIR)/test_c

.PHONY: test
test: test_c test_py test_auth_pool_reuse_with_server

PYTHON ?= python3
# every test_*.py is picked up automatically; test_hardening.py is split per class, so a crash only fails its own test
# every entry gets a fresh sandboxed server (see tests/py/with_server.sh)
HARDENING_TESTS := $(shell sed -n 's/^class \([A-Za-z0-9]*\)(\(Base\|Ota\)):.*/\1/p' tests/py/test_hardening.py | grep -vx Ota)
PY_TESTS := $(filter-out tests/py/test_hardening.py tests/py/test_auth_pool_reuse.py,$(sort $(wildcard tests/py/test_*.py))) \
	$(addprefix tests/py/test_hardening.py::,$(HARDENING_TESTS))

# make test_py TESTS=cors            only entries containing "cors"
# make test_py PYTEST_ARGS="-k name" extra pytest arguments
# ASan fills only the first 4 KiB of a new allocation with garbage by default;
# filling all of it makes use of uninitialised memory fail reliably (Tap495).
.PHONY: test_py
test_py: build
	$(QUIET)$(ECHO) "[ ${CYAN}TEST${NC} ] Run pytest, a fresh sandboxed server per entry"
	$(QUIET)$(PYTHON) -m pytest --version >/dev/null 2>&1 || { echo "pytest is missing: pip install pytest (or apt install python3-pytest)"; exit 1; }
	$(QUIET)rc=0; for t in $(PY_TESTS); do \
		[ -z "$(TESTS)" ] || echo "$$t" | grep -q -- "$(TESTS)" || continue; \
		ASAN_OPTIONS="$${ASAN_OPTIONS:+$$ASAN_OPTIONS:}max_malloc_fill_size=1073741824" \
		tests/py/with_server.sh $(TEST_API_HTTP_PORT) $(TEST_API_HTTPS_PORT) $(TEST_API_HTTPS_API_PORT) 60 -- \
			$(PYTHON) -m pytest -q $(PYTEST_ARGS) $$t || rc=1; \
	done; exit $$rc

.PHONY: test_auth_pool_reuse_with_server
test_auth_pool_reuse_with_server: build
	$(QUIET)$(ECHO) "[ ${CYAN}TEST${NC} ] Start server, run pooled-connection auth regression test, stop server"
	$(QUIET)tests/py/with_server.sh $(TEST_AUTH_HTTP_PORT) $(TEST_AUTH_HTTPS_PORT) $(TEST_AUTH_HTTPS_API_PORT) 60 -- \
		tests/py/run_auth_pool_reuse.sh
