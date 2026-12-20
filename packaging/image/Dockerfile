# The container image of sluice for a cluster, built by the release workflow with BuildKit for
# linux/amd64 and linux/arm64 from what `make release` leaves in build/image/<arch>/, with the
# repository's root as the context. The base holds the CA certificates the gateway verifies a
# destination against and the user nonroot (65532), and nothing to run but sluice; it is pinned by
# digest, and moved by Dependabot (.github/dependabot.yml). The binary's mode is set here: the
# build job's artifact does not keep the mode `make release` left, and a binary without the execute
# bit fails to start for every user, root included.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY --chmod=0755 build/image/${TARGETARCH}/sluice /usr/bin/sluice
COPY packaging/NOTICE build/image/${TARGETARCH}/LICENSE-go /usr/share/doc/sluice/
COPY packaging/licenses /usr/share/doc/sluice/licenses/
USER 65532:65532
ENTRYPOINT ["/usr/bin/sluice"]
