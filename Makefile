# SekurIRCd (C port) -- plain make, no build-system dependency.
#
# Targets:
#   make            release build -> bin/sekurircd
#   make debug      ASan+UBSan build -> bin/sekurircd-debug
#   make check      build + run tests/unit.c
#   make clean
#
# It compiles in parallel, one job per core. make -jN picks another number and make JOBS=N does too; make JOBS=1 builds one file
# at a time. (GNU make 3.81, the one macOS ships, can't see a -j from the command line in here, so there only JOBS= works.)

# Auto-parallel, unless -j was given or there are several goals (they could run side by side: make clean all).
ifeq ($(filter -j% --jobs%,$(MAKEFLAGS)),)
ifeq ($(word 2,$(MAKECMDGOALS)),)
JOBS ?= $(shell n=$$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null); [ "$$n" -ge 1 ] 2>/dev/null && echo $$n || echo 1)
MAKEFLAGS += -j$(JOBS)
endif
endif

CC       ?= cc
SRC_DIR  := src
VEND_DIR := src/vendor
BIN_DIR  := bin
OBJ_DIR  := build

# OpenSSL: try pkg-config first, fall back to common Homebrew prefixes (macOS
# doesn't ship dev headers for its system OpenSSL), then plain -lssl -lcrypto
# for a normal Linux install.
PKG_OPENSSL := $(shell pkg-config --exists openssl 2>/dev/null && echo yes)
ifeq ($(PKG_OPENSSL),yes)
  OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl)
  OPENSSL_LIBS   := $(shell pkg-config --libs openssl)
else
  BREW_OPENSSL := $(firstword $(wildcard /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3))
  ifneq ($(BREW_OPENSSL),)
    OPENSSL_CFLAGS := -I$(BREW_OPENSSL)/include
    OPENSSL_LIBS   := -L$(BREW_OPENSSL)/lib -lssl -lcrypto
  else
    OPENSSL_CFLAGS :=
    OPENSSL_LIBS   := -lssl -lcrypto
  endif
endif

# -Wno-format-truncation: most hits are operator-trusted config strings
# (server name, DNSBL URL, uplink name, ...) declared CFG_STR (256) snprintf'd
# into smaller display buffers; snprintf always null-terminates safely, so
# the worst case is a cosmetically truncated message, never a memory bug.
# -Wno-unknown-warning-option: clang (e.g. Debian's) doesn't know -Wno-format-truncation and would warn about it on every file.
WARN     := -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation -Wno-unknown-warning-option
# -MMD -MP: emit a .d dependency file per .o listing the headers it included,
# so editing a .h (e.g. adding a struct field) correctly triggers a rebuild
# of every .c that includes it -- without this, `make` only looks at .c
# mtimes and happily links stale .o files compiled against an old struct
# layout, which corrupts memory in ways that are miserable to debug.
# Hardening. This daemon parses untrusted input on every socket, so the
# usual defaults are worth the handful of cycles:
#   -fstack-protector-strong  turns a stack-buffer overflow into a clean abort
#                             instead of controlled corruption
#   -D_FORTIFY_SOURCE=2       compile-time + runtime checks on the str*/mem*
#                             family (needs an optimizing build, hence -O2)
#   -Wformat-security         catches a non-literal format string
#   -Wvla                     there are no variable-length arrays here; keep it that way
# RELRO/BIND_NOW/noexecstack and -pie are GNU-ld spellings; macOS links PIE by
# default and its ld rejects -z, so they're Linux-only.
UNAME_S := $(shell uname -s)
HARDEN_CFLAGS  := -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
                  -Wformat -Wformat-security -Wvla
HARDEN_LDFLAGS :=
ifeq ($(UNAME_S),Linux)
  HARDEN_CFLAGS  += -fPIE
  HARDEN_LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
endif

CFLAGS   ?= -std=c11 -O2 -g $(WARN) $(HARDEN_CFLAGS) -MMD -MP
# _POSIX_C_SOURCE: glibc hides strtok_r/localtime_r/struct sigaction under
# -std=c11 (strict ISO) unless a POSIX feature-test macro is defined; macOS's
# libc exposes them regardless, so this was silently missing before.
# Flags the build can't work without, kept out of CFLAGS (which `CFLAGS ?=` lets
# the environment replace wholesale -- dropping -std=c11, dependency tracking
# and all the hardening with it).
REQ_CFLAGS := -std=c11 -MMD -MP $(HARDEN_CFLAGS)
CPPFLAGS := -I$(SRC_DIR) -I$(VEND_DIR) -D_POSIX_C_SOURCE=200809L $(OPENSSL_CFLAGS) $(REQ_CFLAGS)
# NetBSD hides its non-POSIX declarations (kqueue among them) once _POSIX_C_SOURCE is set, unless _NETBSD_SOURCE is too.
ifeq ($(UNAME_S),NetBSD)
  CPPFLAGS += -D_NETBSD_SOURCE
endif
LDFLAGS  ?= $(HARDEN_LDFLAGS)
LDLIBS   := $(OPENSSL_LIBS) -lpthread

CORE_SRCS := $(SRC_DIR)/ev.c $(SRC_DIR)/proto.c $(SRC_DIR)/crypto.c $(SRC_DIR)/log.c $(SRC_DIR)/config.c \
             $(SRC_DIR)/channel.c $(SRC_DIR)/client.c $(SRC_DIR)/server.c $(SRC_DIR)/net.c \
             $(SRC_DIR)/link.c $(SRC_DIR)/worker.c \
             $(SRC_DIR)/cmd.c $(SRC_DIR)/cmd_reg.c $(SRC_DIR)/cmd_chan.c $(SRC_DIR)/cmd_user.c \
             $(SRC_DIR)/cmd_oper.c $(SRC_DIR)/cmd_info.c $(SRC_DIR)/cmd_stats.c $(SRC_DIR)/spam.c $(SRC_DIR)/protection.c $(SRC_DIR)/ws.c $(SRC_DIR)/history.c $(SRC_DIR)/netsync.c $(SRC_DIR)/xline.c $(SRC_DIR)/metadata.c $(SRC_DIR)/classes.c $(SRC_DIR)/build.c
VEND_SRCS := $(VEND_DIR)/tomlc17.c $(VEND_DIR)/cJSON.c
MAIN_SRC  := $(SRC_DIR)/main.c

ALL_SRCS  := $(CORE_SRCS) $(VEND_SRCS) $(MAIN_SRC)
ALL_OBJS  := $(patsubst %.c,$(OBJ_DIR)/%.o,$(ALL_SRCS))

# Build id for /VERSION: short commit (+ -dirty), "release" outside git. build.o depends on
# every other object, so it is regenerated whenever anything else is.
BUILD_ID := $(shell if id=$$(git rev-parse --short HEAD 2>/dev/null); then git diff --quiet HEAD 2>/dev/null || id=$$id-dirty; echo $$id; else echo release; fi)
# "-git.<commit date>" on the version (1.2.3-git.20261018) for any checkout that isn't exactly a v* release tag: the
# commits since the last release, dated by HEAD's commit (so rebuilding the same code gives the same version).
# version.h stays the plain release number; a tarball without .git is the release itself. Keep tools/upgrade.py's
# git_version() in step with this.
VERSION_SUFFIX := $(shell if git rev-parse HEAD >/dev/null 2>&1 && ! git describe --exact-match --tags --match 'v[0-9]*' HEAD >/dev/null 2>&1; then echo -git.$$(git log -1 --format=%cd --date=format:%Y%m%d HEAD); fi)
# Rebuild build.o when the id/suffix changes even if no source did (a commit, a new tag).
BUILD_STAMP := $(OBJ_DIR)/build-id
$(shell mkdir -p $(OBJ_DIR); echo '$(BUILD_ID)$(VERSION_SUFFIX)' | cmp -s - $(BUILD_STAMP) || echo '$(BUILD_ID)$(VERSION_SUFFIX)' > $(BUILD_STAMP))
# The line above writes it when the id changed; this rule writes it again if it is gone by the time it is needed (make clean all).
$(BUILD_STAMP):
	@mkdir -p $(dir $@); echo '$(BUILD_ID)$(VERSION_SUFFIX)' > $@
$(OBJ_DIR)/$(SRC_DIR)/build.o: CPPFLAGS += -DSEKURIRCD_BUILD='"$(BUILD_ID)"' -DSEKURIRCD_VERSION_SUFFIX='"$(VERSION_SUFFIX)"'
$(OBJ_DIR)/$(SRC_DIR)/build.o: $(filter-out $(OBJ_DIR)/$(SRC_DIR)/build.o,$(ALL_OBJS)) $(BUILD_STAMP)
build-debug/$(SRC_DIR)/build.o: CPPFLAGS += -DSEKURIRCD_BUILD='"$(BUILD_ID)-asan"' -DSEKURIRCD_VERSION_SUFFIX='"$(VERSION_SUFFIX)"'

.DEFAULT_GOAL := all
.PHONY: fuzz all debug check itest clean
all: $(BIN_DIR)/sekurircd $(BIN_DIR)/services $(BIN_DIR)/chanserv

$(OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BIN_DIR)/sekurircd: $(ALL_OBJS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

fuzz: CFLAGS := -std=c11 -O1 -g $(WARN) -fsanitize=address,undefined -fno-omit-frame-pointer
fuzz: LDFLAGS += -fsanitize=address,undefined
fuzz: $(HEADERS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $(BIN_DIR)/fuzz tests/fuzz.c $(CORE_SRCS) $(SRC_DIR)/scram.c $(VEND_SRCS) $(LDLIBS)
	ASAN_OPTIONS=detect_leaks=0 $(BIN_DIR)/fuzz

debug: CFLAGS := -std=c11 -O0 -g $(WARN) -MMD -MP -fsanitize=address,undefined -fno-omit-frame-pointer
debug: LDFLAGS += -fsanitize=address,undefined
debug: OBJ_DIR := build-debug
debug: $(BIN_DIR)/sekurircd-debug

$(BIN_DIR)/sekurircd-debug: $(patsubst %.c,build-debug/%.o,$(ALL_SRCS))
	@mkdir -p $(BIN_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

build-debug/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

HEADERS := $(wildcard $(SRC_DIR)/*.h $(VEND_DIR)/*.h)
UNIT_SRCS := tests/unit.c $(CORE_SRCS) $(SRC_DIR)/accounts.c $(SRC_DIR)/scram.c $(VEND_SRCS) # accounts/SCRAM: services-only code, unit-tested here
check: $(BIN_DIR)/unit
	./$(BIN_DIR)/unit

# These two compile straight from sources (no .o/.d files), so list the headers explicitly.
# End-to-end tests: real ircd/services processes on localhost ports (tests/itest/).
itest: all
	python3 tests/itest/run.py

$(BIN_DIR)/unit: $(UNIT_SRCS) $(HEADERS)
	@mkdir -p $(BIN_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(UNIT_SRCS) $(LDLIBS)

# The services daemon (NickServ, ChanServ, MemoServ, GroupServ, HostServ, BotServ). Shares the ircd's account store, SCRAM and crypto code, nothing else.
SERVICES_SRCS := services/chanserv.c services/nickserv.c services/memoserv.c services/groupserv.c services/hostserv.c services/botserv.c services/stats.c services/tlslink.c $(SRC_DIR)/proto.c $(SRC_DIR)/crypto.c $(SRC_DIR)/log.c \
                 $(SRC_DIR)/accounts.c $(SRC_DIR)/scram.c $(VEND_SRCS)
$(BIN_DIR)/services: $(SERVICES_SRCS) $(HEADERS) services/svc.h
	@mkdir -p $(BIN_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(SERVICES_SRCS) $(LDLIBS)

# ponytail: bin/chanserv = the same program under its old name, so an install upgraded by the previous upgrade.py
# (which builds, checks and installs bin/chanserv) still gets working services. It answers --version as "chanserv".
# Drop once nothing older than this release is being upgraded from.
$(BIN_DIR)/chanserv: $(BIN_DIR)/services
	cp $< $@

clean:
	rm -rf $(OBJ_DIR) build-debug $(BIN_DIR)

# --- install / uninstall (Linux + systemd, no root/sudo) -------------------
#
# Fully rootless: everything lives under $HOME and units are systemd *user*
# units (systemctl --user ...), not system units -- no useradd, no /etc, no
# sudo anywhere in this recipe. sekurircd/services never needed root anyway:
# their ports (6667/6697) are both >1024.
#
# Layout ($XDG_CONFIG_HOME/$XDG_STATE_HOME honored if set):
#   $(PREFIX)/bin/{sekurircd,services}    -- binaries (default ~/.local/bin)
#   $(SYSCONFDIR)/                        -- config (default ~/.config/sekurircd;
#                                             [accounts] writes accounts.json here)
#   $(STATEDIR)/ircd/                     -- ircd WorkingDirectory (pidfile, logs/)
#   $(STATEDIR)/services/                 -- services WorkingDirectory (pidfile)
#   $(STATEDIR)/stats/                    -- the stats panel's database and the collector's log
#   $(PREFIX)/lib/sekurircd/stats/        -- netstats.py + its page template (Python 3.11+, run by netstats.service)
#                                             (default state dir ~/.local/state/sekurircd)
#   $(UNITDIR)/{sekurircd,services,netstats}.service (default ~/.config/systemd/user)
#
# Only ships templates (config/*.template.*), never a live file: sekurircd.toml/services.toml
# need operator-chosen operators/secrets (the "cp *.template.toml" quick-start flow), and the ircd
# creates a missing ircd.motd/oper.motd/ircd.rules/spamfilters.conf from its template at start,
# so a reinstall never overwrites the ones you (or SPAMFILTER ADD) edited.
PREFIX     ?= $(HOME)/.local
SYSCONFDIR ?= $(shell echo "$${XDG_CONFIG_HOME:-$$HOME/.config}/sekurircd")
STATEDIR   ?= $(shell echo "$${XDG_STATE_HOME:-$$HOME/.local/state}/sekurircd")
UNITDIR    ?= $(shell echo "$${XDG_CONFIG_HOME:-$$HOME/.config}/systemd/user")

.PHONY: install uninstall
install: all
	@[ "$$(uname -s)" = Linux ] || { echo "make install: Linux + systemd only" >&2; exit 1; }
	@[ "$$(id -u)" != 0 ] || echo "WARNING: running as root is not recommended -- the daemons never need it (ports 6667/6697 are >1024). Use a dedicated unprivileged user." >&2
	install -d $(PREFIX)/bin
	install -m755 $(BIN_DIR)/sekurircd $(BIN_DIR)/services $(PREFIX)/bin/
	install -d $(SYSCONFDIR) $(STATEDIR)/ircd/logs $(STATEDIR)/services $(STATEDIR)/chanserv $(UNITDIR)
	@# bin/services replaces the standalone chanserv: retire its unit (its data files are left where they are)
	-systemctl --user disable --now chanserv 2>/dev/null; rm -f $(UNITDIR)/chanserv.service $(PREFIX)/bin/chanserv
	sed -e 's|^chanserv_pidfile = ""|chanserv_pidfile = "$(STATEDIR)/services/services.pid"|' \
	    config/sekurircd.template.toml > $(SYSCONFDIR)/sekurircd.template.toml
	chmod 644 $(SYSCONFDIR)/sekurircd.template.toml
	install -m644 config/protection.template.toml config/spamfilters.template.conf $(SYSCONFDIR)/
	install -m644 services/services.template.toml $(SYSCONFDIR)/
	@# the stats panel: its template keeps data out of the config dir (absolute paths into $(STATEDIR)/stats)
	install -d $(PREFIX)/lib/sekurircd/stats/assets $(STATEDIR)/stats
	install -m755 stats/netstats.py $(PREFIX)/lib/sekurircd/stats/
	install -m644 stats/assets/page.html stats/assets/world-110m.json $(PREFIX)/lib/sekurircd/stats/assets/
	sed -e 's|^log = "events.log"|log = "$(STATEDIR)/stats/events.log"|' -e 's|^database = "stats.db"|database = "$(STATEDIR)/stats/stats.db"|' \
	    -e 's|^file = "dbip-city-lite.csv.gz"|file = "$(STATEDIR)/stats/dbip-city-lite.csv.gz"|' \
	    stats/stats.template.toml > $(SYSCONFDIR)/stats.template.toml
	chmod 644 $(SYSCONFDIR)/stats.template.toml
	install -m644 config/ircd.template.motd config/ircd.template.smotd config/oper.template.motd config/ircd.template.rules $(SYSCONFDIR)/
	sed -e 's|/usr/local/bin|$(PREFIX)/bin|g' -e 's|/etc/sekurircd|$(SYSCONFDIR)|g' -e 's|/var/lib/sekurircd|$(STATEDIR)|g' \
	    systemd/sekurircd.service > $(UNITDIR)/sekurircd.service
	sed -e 's|/usr/local/bin|$(PREFIX)/bin|g' -e 's|/etc/sekurircd|$(SYSCONFDIR)|g' -e 's|/var/lib/sekurircd|$(STATEDIR)|g' \
	    systemd/services.service > $(UNITDIR)/services.service
	sed -e 's|/usr/local/lib|$(PREFIX)/lib|g' -e 's|/etc/sekurircd|$(SYSCONFDIR)|g' -e 's|/var/lib/sekurircd|$(STATEDIR)|g' \
	    systemd/netstats.service > $(UNITDIR)/netstats.service
	systemctl --user daemon-reload
	@echo "installed under $(PREFIX), $(SYSCONFDIR), $(STATEDIR)."
	@echo "next: cp $(SYSCONFDIR)/sekurircd.template.toml $(SYSCONFDIR)/sekurircd.toml (edit it), then:"
	@echo "  optional Protection bundle (DNSBL, proxy scanner, limits, spam): cp $(SYSCONFDIR)/protection.template.toml $(SYSCONFDIR)/protection.toml"
	@echo "  systemctl --user enable --now sekurircd services"
	@echo "  optional stats panel (on the hub): cp $(SYSCONFDIR)/stats.template.toml $(SYSCONFDIR)/stats.toml, set [collector] enabled = true,"
	@echo "    python3 $(PREFIX)/lib/sekurircd/stats/netstats.py -c $(SYSCONFDIR)/stats.toml --user --admin --add NAME, then systemctl --user enable --now netstats"
	@echo "firewall: allow the ports you enable in sekurircd.toml (plain 6667, TLS 6697, WebSocket 8080, server-link 7000 only for remote servers;"
	@echo "  services link over loopback so they need none). ufw: sudo ufw allow 6667,6697/tcp | firewalld: sudo firewall-cmd --permanent --add-port=6697/tcp && sudo firewall-cmd --reload"
	@echo "  BSD pf: add 'pass in proto tcp to port { 6667 6697 }' to /etc/pf.conf, then 'pfctl -f /etc/pf.conf' | cloud hosts: also open them in the provider's security group"
	@echo "to keep running after logout / before login: loginctl enable-linger \$$(whoami)  (no sudo; may prompt for your own password)"

uninstall:
	@[ "$$(uname -s)" = Linux ] || { echo "make uninstall: Linux + systemd only" >&2; exit 1; }
	-systemctl --user disable --now netstats 2>/dev/null
	rm -f $(PREFIX)/bin/sekurircd $(PREFIX)/bin/services $(PREFIX)/bin/chanserv
	rm -rf $(PREFIX)/lib/sekurircd
	rm -f $(UNITDIR)/sekurircd.service $(UNITDIR)/services.service $(UNITDIR)/chanserv.service $(UNITDIR)/netstats.service
	systemctl --user daemon-reload
	@echo "uninstalled binaries + unit files. left in place (remove by hand if you want):" \
	      "$(SYSCONFDIR), $(STATEDIR)"

-include $(ALL_OBJS:.o=.d)
-include $(patsubst %.c,build-debug/%.d,$(ALL_SRCS))
