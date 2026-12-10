# A clean machine for scripts/reproduce_clean_env.sh: Ubuntu 22.04 pinned by digest,
# plus the exact toolchains AliasZero was measured with. Every download is checked
# against its SHA-256, so a build either gets these bytes or stops.
#
#   docker build -t aliaszero-repro repro
#   docker run --rm -v "$PWD":/src:ro -v "$PWD/provenance":/out aliaszero-repro
#
# BASE can point at a mirror of the same image, for example
#   --build-arg BASE=mirror.gcr.io/library/ubuntu@sha256:b000e69a...
# The digest is the multi-arch index, so amd64 and arm64 both work.
ARG BASE=ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
FROM ${BASE}

ARG TARGETARCH
# Go comes from the module proxy's toolchain zip (the same bytes `GOTOOLCHAIN=go1.27.4` downloads).
ARG GO_VERSION=1.27.4
ARG GO_SHA256_amd64=7ecd542f86ccbbb5017de33ac529872bc48c71f4edb658d63a18d2206f482b9b
ARG GO_SHA256_arm64=7088ab020c533c258eef3c8ba2a30f13749eec2f559d5d452bd0ddd4eafb51d8
ARG NODE_VERSION=22.23.5
ARG NODE_SHA256_amd64=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8
ARG NODE_SHA256_arm64=2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09

ENV DEBIAN_FRONTEND=noninteractive
# Python 3.10 is Ubuntu 22.04's own. apt packages float within the release's updates;
# the run records the exact versions it got in provenance/clean_env_run.json.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git unzip xz-utils python3 python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*

RUN set -eu; arch="${TARGETARCH:-amd64}"; \
    case "$arch" in amd64) gosum="$GO_SHA256_amd64"; nodearch=x64; nodesum="$NODE_SHA256_amd64";; \
                    arm64) gosum="$GO_SHA256_arm64"; nodearch=arm64; nodesum="$NODE_SHA256_arm64";; \
                    *) echo "unsupported architecture $arch" >&2; exit 1;; esac; \
    curl -fsSL -o /tmp/go.zip "https://proxy.golang.org/golang.org/toolchain/@v/v0.0.1-go${GO_VERSION}.linux-${arch}.zip"; \
    echo "${gosum}  /tmp/go.zip" | sha256sum -c -; \
    mkdir /tmp/gotc && unzip -q /tmp/go.zip -d /tmp/gotc; \
    mv "/tmp/gotc/golang.org/toolchain@v0.0.1-go${GO_VERSION}.linux-${arch}" /usr/local/go; \
    curl -fsSL -o /tmp/node.tar.xz "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${nodearch}.tar.xz"; \
    echo "${nodesum}  /tmp/node.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1; \
    rm -rf /tmp/go.zip /tmp/gotc /tmp/node.tar.xz

# GOTOOLCHAIN=local: use exactly this Go, never download another.
ENV PATH=/usr/local/go/bin:/root/go/bin:$PATH GOTOOLCHAIN=local
CMD ["bash", "/src/scripts/reproduce_clean_env.sh", "--inside"]
