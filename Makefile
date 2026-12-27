.PHONY: lint format format-apply test build ci notice release sign-release gen

# The one statement of the product's Go toolchain is the toolchain line of go.work. nfpm, a tool
# outside go.work, is built with the go line of tooling/nfpm/go.mod (also in packaging/build.sh).
export GOTOOLCHAIN := $(shell sed -n 's/^toolchain //p' go.work)

# The modules every check covers: the ones go.work lists, so a new module joins by adding its use
# line there. tooling/nfpm, which pins the nfpm packages are built with, stays out of go.work on
# purpose: its dependencies are no part of sluice.
MODULES := $(shell GOTOOLCHAIN=$(GOTOOLCHAIN) go list -m -f '{{.Dir}}')

define each_module
@set -e; \
n=0; \
for dir in $(MODULES); do n=$$((n+1)); $(1); done; \
if [ "$$n" -eq 0 ]; then echo "$@: go.work lists no module" >&2; exit 1; fi; \
echo "$@: covered $$n module(s) selected by go list -m over go.work"
endef

# count_packages prints the packages ./... selects in $$dir and fails on zero.
define count_packages
p=$$(cd "$$dir" && go list ./... | wc -l); \
echo "$@: $$dir: ./... selects $$p package(s)"; \
if [ "$$p" -eq 0 ]; then echo "$@: $$dir: no packages" >&2; exit 1; fi
endef

# govulncheck is run from source at this version: the module checksum database verifies it. It
# reads the vulnerability database, so lint needs the network.
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0

# The platforms a release carries sluice for.
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

# notice fails unless packaging/NOTICE names, and packaging/licenses/<module path>/ holds the licence
# of, every module other than this repository's that sluice links on a platform of PLATFORMS. go list reads the modules from the packages a build would take, so it builds nothing.
# It is a script, and no licence tool, because NOTICE is written by hand.
notice:
	@set -e; \
	all=; \
	for p in $(PLATFORMS); do \
	  mods=$$(CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go list -deps -f '{{with .Module}}{{.Path}}{{end}}' ./cmd/sluice); \
	  all="$$all $$mods"; \
	done; \
	deps=$$(printf '%s\n' $$all | LC_ALL=C sort -u | grep -vE '^github\.com/garamsh/sluice(/|$$)'); \
	n=0; bad=0; \
	for dep in $$deps; do n=$$((n+1)); \
	  if ! find packaging/licenses/$$dep -maxdepth 1 -type f 2>/dev/null | grep -q . || ! grep -qE "(^|[ :])$$dep(,|$$)" packaging/NOTICE; then \
	    echo "$@: sluice links $$dep, which packaging/NOTICE does not name or packaging/licenses/$$dep does not hold the licence of" >&2; bad=1; fi; \
	done; \
	if [ "$$n" -eq 0 ]; then echo "$@: go list names no linked module" >&2; exit 1; fi; \
	if [ "$$bad" -ne 0 ]; then exit 1; fi; \
	echo "$@: covered $$n module(s) selected by go list -deps ./cmd/sluice over $(PLATFORMS)"

# lint is notice; go mod tidy -diff over every module and tooling/nfpm (it fails, and changes
# nothing, when go.mod or go.sum is not tidy); go vet and go fix -diff over every module, and go vet again with
# GOOS=darwin, where the files that build on Linux alone are left out; shellcheck over the scripts of
# packaging/ (it must be installed; the GitHub-hosted runner has it); and govulncheck over every
# module.
lint: notice
	$(call each_module, (cd "$$dir" && go mod tidy -diff))
	cd tooling/nfpm && GOWORK=off GOTOOLCHAIN=go$$(sed -n 's/^go //p' go.mod) go mod tidy -diff
	$(call each_module, $(count_packages); (cd "$$dir" && go vet ./... && GOOS=darwin go vet ./... && \
	  { fix=$$(go fix -diff ./... 2>&1) || { echo "$$fix" >&2; echo "$@: $$dir: go fix would change the files above; run go fix" >&2; exit 1; }; } && \
	  echo "$@: $$dir: go fix -diff over the $$p package(s) of ./... found nothing to change"))
	@set -e; \
	command -v shellcheck >/dev/null || { echo "$@: shellcheck is not installed" >&2; exit 1; }; \
	n=$$(git ls-files --cached --others --exclude-standard -z -- 'packaging/*.sh' | tr -cd '\0' | wc -c); \
	echo "$@: $$(shellcheck --version | sed -n 2p): $$n script(s) selected by git ls-files --cached --others --exclude-standard 'packaging/*.sh'"; \
	if [ "$$n" -eq 0 ]; then echo "$@: no script under packaging/" >&2; exit 1; fi; \
	git ls-files --cached --others --exclude-standard -z -- 'packaging/*.sh' | xargs -0 shellcheck -x -P SCRIPTDIR
	$(call each_module, (cd "$$dir" && go run $(GOVULNCHECK) ./...))

format:
	$(call each_module, \
	files=$$(cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | tr -cd '\0' | wc -c); \
	echo "$@: $$dir: $$files .go file(s) selected by git ls-files --cached --others --exclude-standard"; \
	if [ "$$files" -eq 0 ]; then echo "$@: $$dir: no .go files" >&2; exit 1; fi; \
	bad=$$(cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | xargs -0 gofmt -l); \
	if [ -n "$$bad" ]; then echo "$$bad" >&2; echo "$@: $$dir: unformatted files above" >&2; exit 1; fi)

format-apply:
	$(call each_module, (cd "$$dir" && git ls-files --cached --others --exclude-standard -z -- '*.go' | xargs -0 gofmt -w))

# gen generates tokenapi/tokenv1, the Go code of the token broker's API, from
# tokenapi/proto/sluice/token/v1/token.proto, with buf run from source at the version below and the
# plugins tokenapi/buf.gen.yaml pins. The generated code is committed: a build needs no generator.
BUF := github.com/bufbuild/buf/cmd/buf@v1.76.0

gen:
	cd tokenapi && go run $(BUF) lint && go run $(BUF) generate

# TEST_TIMEOUT bounds each package's test binary: go test prints every goroutine of a package that
# runs past it and fails it. ci.yml sets it below the job's timeout, so a hung test is named in the
# log.
TEST_TIMEOUT ?= 10m

# The tests need neither root, a network nor a VM. One go test run takes every module's packages.
# packaging/build-test.sh builds the packages twice, from checkouts that differ in times and modes,
# and fails unless the two give the same bytes, so a release run again for its tag reproduces its
# SHA256SUMS.
test:
	$(call each_module, $(count_packages))
	go test -race -count=1 -timeout $(TEST_TIMEOUT) $(addsuffix /...,$(MODULES))
	packaging/build-test.sh

# build builds every module on its own, outside the workspace, so a module that builds only with
# go.work's help fails here; its output goes to /dev/null. sluice runs on Linux and on macOS, so it
# is built for darwin/arm64 and darwin/amd64 without cgo as well.
build:
	$(call each_module, $(count_packages); (cd "$$dir" && GOWORK=off go build -o /dev/null ./...))
	@set -e; for arch in arm64 amd64; do \
	  CGO_ENABLED=0 GOOS=darwin GOARCH=$$arch go build -trimpath -o /dev/null ./cmd/sluice; \
	  echo "build: sluice builds for darwin/$$arch"; \
	done

ci: lint format test build

# release builds the assets of a release into build/release: a tarball of sluice for each of linux
# and darwin on amd64 and arm64, holding the binary, packaging/NOTICE and Go's licence in a directory
# of the tarball's name, staged in build/stage (notice runs first), and the .deb, .rpm and
# .pkg.tar.zst of sluice for linux on amd64 and arm64 (packaging/build.sh). It also leaves each linux binary and Go's
# licence in build/image/<arch>/, which packaging/image/Dockerfile copies into the container image.
# SHA256SUMS lists every asset. Go builds with -trimpath and -buildvcs=false and without cgo, so the
# binaries do not depend on the checkout's path, its history or the host's libc, and every file is
# dated at the commit; SHA256SUMS lists the assets in C order, whatever the host's locale. Two builds
# of one commit give the same SHA256SUMS (packaging/build-test.sh checks the packages). VERSION is
# the tag the release is cut for and has no default. It refuses to run over an earlier build: build/
# must not exist, as in a fresh checkout.
release: notice
	@set -e; \
	if [ -z "$(VERSION)" ]; then echo "$@: VERSION is not set; it is the tag the release is cut for" >&2; exit 1; fi; \
	if [ -e build ]; then echo "$@: build/ exists; release builds into a fresh build/, so move the old one away" >&2; exit 1; fi; \
	mkdir -p build/release build/stage build/image; \
	epoch=$$(git log -1 --format=%ct); \
	for p in $(PLATFORMS); do os=$${p%/*}; arch=$${p#*/}; \
	  name=sluice-$(VERSION)-$$os-$$arch; mkdir -p build/stage/$$name; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -buildvcs=false -ldflags "-X main.version=$(VERSION)" -o build/stage/$$name/sluice ./cmd/sluice; \
	  cp packaging/NOTICE build/stage/$$name/NOTICE; cp "$$(go env GOROOT)/LICENSE" build/stage/$$name/LICENSE-go; \
	  cp -R packaging/licenses build/stage/$$name/licenses; \
	  tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u+w,go-w --mtime=@$$epoch -C build/stage -cf - $$name | gzip -n >build/release/$$name.tar.gz; \
	  if [ "$$os" = linux ]; then \
	    mkdir -p build/image/$$arch; cp build/stage/$$name/sluice build/stage/$$name/LICENSE-go build/image/$$arch/; \
	    SOURCE_DATE_EPOCH=$$epoch packaging/build.sh "$(VERSION)" $$arch build/stage/$$name build/release; \
	  fi; \
	done; \
	(cd build/release && export LC_ALL=C && sha256sum -- * >../SHA256SUMS && mv ../SHA256SUMS SHA256SUMS); \
	n=$$(wc -l <build/release/SHA256SUMS); \
	echo "$@: $$n asset(s) for $(VERSION), selected by listing build/release after the build"; \
	if [ "$$n" -ne 10 ]; then echo "$@: expected 10 assets: 4 tarballs and 6 package files" >&2; exit 1; fi; \
	cat build/release/SHA256SUMS

# sign-release signs the package files and SHA256SUMS of build/release, as release wrote them, with
# the project's OpenPGP key (packaging/sign.sh, docs/architecture/adr/0010): a header signature in
# each .rpm, a detached <file>.sig beside each Arch package, the public key as sluice.asc, and
# SHA256SUMS written again over them all and signed as SHA256SUMS.asc. It then checks each signature
# with sluice.asc alone. The key is the armored OpenPGP secret key in the environment variable
# PACKAGES_SIGNING_KEY, with its passphrase, if any, in PACKAGES_SIGNING_PASSPHRASE; without it a
# pre-release is left unsigned and a release fails. Every signature is dated SIGN_TIME, HEAD's commit
# time, or the signing key's creation if that is later, so a second run over the same build writes
# the same bytes. It needs gpg, gpgv, rpmsign and rpmkeys. VERSION is the release's tag.
SIGN_TIME ?= $(shell git log -1 --format=%ct HEAD)

sign-release:
	@if [ -z "$(VERSION)" ]; then echo "$@: VERSION is not set; it is the tag of the release in build/release" >&2; exit 1; fi
	packaging/sign.sh build/release "$(VERSION)" "$(SIGN_TIME)"
