# Analysis sandbox images for the x86-64 worker. Build with `make sandbox-images`.
# Bases are pinned by digest, downloads by SHA-256 and apt packages by snapshot date.
ARG DEBIAN=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG JDK=eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1
ARG JRE=eclipse-temurin:21-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7
ARG GO=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
ARG GO_LEGACY=golang:1.22.12-bookworm@sha256:3d699e4d15d0f8f13c9195c0632a16702b8cbdece2955af1c23b37ae5d55a253

FROM ${DEBIAN} AS snapshot
ARG SNAPSHOT=20261220T000000Z
RUN rm /etc/apt/sources.list.d/debian.sources \
 && printf 'deb http://snapshot.debian.org/archive/%s/%s %s main\n' \
      debian "$SNAPSHOT" bookworm \
      debian "$SNAPSHOT" bookworm-updates \
      debian-security "$SNAPSHOT" bookworm-security > /etc/apt/sources.list \
 && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot

FROM snapshot AS unpack
RUN apt-get update && apt-get install -y --no-install-recommends unzip=6.0-28 xz-utils=5.4.1-1+deb12u1
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip /dl/ghidra.zip
ADD --checksum=sha256:1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3 \
    https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip /dl/jadx.zip
ADD --checksum=sha256:9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf \
    https://github.com/rizinorg/rizin/releases/download/v0.9.1/rizin-v0.9.1-static-x86_64.tar.xz /dl/rizin.tar.xz

FROM unpack AS ghidra-dist
RUN unzip -q /dl/ghidra.zip -d /opt && mv /opt/ghidra_*_PUBLIC /opt/ghidra \
 && sed -i 's/^MAXMEM=.*/MAXMEM=512M/' /opt/ghidra/support/analyzeHeadless

FROM unpack AS jadx-dist
RUN unzip -q /dl/jadx.zip -d /opt/jadx

FROM unpack AS rizin-dist
RUN mkdir /opt/rizin && tar -C /opt/rizin -xJf /dl/rizin.tar.xz

FROM unpack AS upx-dist
ADD --checksum=sha256:ddc2654063fe4dc80d95b420788494e4db078ebb01a650692d623b5a9906e61e \
    https://github.com/upx/upx/releases/download/v5.0.2/upx-5.0.2-amd64_linux.tar.xz /dl/upx.tar.xz
RUN mkdir /upx && tar -xJf /dl/upx.tar.xz -C /upx --strip-components=1

FROM ${GO} AS go-symbols
COPY gosymbols/main.go /src/gosymbols.go
RUN CGO_ENABLED=0 go build -trimpath -o /out/gosymbols /src/gosymbols.go
RUN go list std > /out/go-stdlib.txt

FROM ${JDK} AS ghidra
COPY --from=ghidra-dist /opt/ghidra /opt/ghidra
COPY --from=upx-dist /upx/upx /usr/local/bin/upx
COPY --from=go-symbols /out/gosymbols /usr/local/bin/gosymbols
COPY --from=go-symbols /out/go-stdlib.txt /opt/crawler/go-stdlib.txt
COPY --chmod=0755 scripts/analyzeHeadless /usr/local/bin/analyzeHeadless
COPY --chmod=0755 scripts/crawler-ghidra /usr/local/bin/crawler-ghidra
COPY scripts/EnableGoAnalysis.java /opt/crawler/scripts/EnableGoAnalysis.java
COPY --chmod=0755 scripts/ExportDecompiledC.java /opt/crawler/scripts/ExportDecompiledC.java
# The JVM takes user.home from passwd, which the sandbox uid may not have or cannot write.
ENV HOME=/tmp/home JAVA_TOOL_OPTIONS=-Duser.home=/tmp/home

FROM ${JRE} AS jadx
COPY --from=jadx-dist /opt/jadx /opt/jadx
ENV PATH=/opt/jadx/bin:/opt/java/openjdk/bin:/usr/local/bin:/usr/bin:/bin HOME=/tmp/home JAVA_OPTS=-Xmx512m JAVA_TOOL_OPTIONS=-Duser.home=/tmp/home

FROM ${DEBIAN} AS rizin
COPY --from=rizin-dist /opt/rizin /usr/local
ENV HOME=/tmp/home

FROM snapshot AS yara
RUN apt-get update && apt-get install -y --no-install-recommends yara=4.2.3-4 && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 rules/crawler.yar /opt/crawler/rules/crawler.yar

# Harmless test binaries, compiled from the sources in fixtures/.
FROM snapshot AS elf-fixture
RUN apt-get update && apt-get install -y --no-install-recommends gcc=4:12.2.0-3 libc6-dev=2.36-9+deb12u15
COPY fixtures/hello.c /src/hello.c
RUN mkdir /out && gcc -O0 -o /out/hello.elf /src/hello.c

FROM ${JDK} AS jar-fixture
COPY fixtures/Hello.java /src/Hello.java
RUN javac -d /tmp/classes /src/Hello.java && mkdir /out && jar --create --file /out/hello.jar -C /tmp/classes .

FROM ${GO} AS recent-go-fixtures
COPY fixtures/go/dotless/ /src/
COPY --from=upx-dist /upx/upx /usr/local/bin/upx
WORKDIR /src
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/hello-go-recent.elf . \
 && upx -q -o /out/hello-go-upx.elf /out/hello-go-recent.elf

FROM ${GO_LEGACY} AS legacy-go-fixture
COPY fixtures/go/hello.go /src/hello.go
RUN CGO_ENABLED=0 go build -trimpath -gcflags=runtime/internal/atomic=-l -ldflags="-s -w" \
    -o /out/hello-go-legacy.elf /src/hello.go

FROM scratch AS fixtures
COPY --from=elf-fixture /out/hello.elf /
COPY --from=jar-fixture /out/hello.jar /
COPY --from=recent-go-fixtures /out/ /
COPY --from=legacy-go-fixture /out/ /
