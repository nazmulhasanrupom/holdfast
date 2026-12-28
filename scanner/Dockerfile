# Downloads nuclei, its templates, Nikto, ssh-audit, Lynis, Trivy and ZAP, each checked against a fixed
# hash, and cuts the templates, Nikto and ZAP down to what only looks. Only the results go into the image.
FROM node:24-slim AS downloads
RUN apt-get update \
  && apt-get install -y --no-install-recommends unzip zip \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /build
ENV NUCLEI_VERSION=3.11.1 \
  NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 \
  NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 \
  TEMPLATES_VERSION=10.5.5 TEMPLATES_SHA256=8c822cc932e5d61bc43ebd5802347c027ed47260067d55671d8c32e5e8c069fa \
  NIKTO_VERSION=2.6.1 NIKTO_SHA256=d1ca1acb05d81a5a6f374c0afdd76b33afa0089278631a20673c0210a71d992f
RUN printf '%s\n' \
  "const [url, file] = process.argv.slice(2);" \
  "const r = await fetch(url);" \
  "if (!r.ok) throw new Error(r.status + ' ' + url);" \
  "(await import('node:fs')).writeFileSync(file, Buffer.from(await r.arrayBuffer()));" > fetch.mjs
RUN arch="$(dpkg --print-architecture)" \
  && case "$arch" in amd64) sum="$NUCLEI_SHA256_AMD64" ;; arm64) sum="$NUCLEI_SHA256_ARM64" ;; *) exit 1 ;; esac \
  && node fetch.mjs "https://github.com/projectdiscovery/nuclei/releases/download/v$NUCLEI_VERSION/nuclei_${NUCLEI_VERSION}_linux_$arch.zip" nuclei.zip \
  && echo "$sum  nuclei.zip" | sha256sum -c - \
  && unzip -q nuclei.zip nuclei
RUN node fetch.mjs "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v$TEMPLATES_VERSION.tar.gz" templates.tgz \
  && echo "$TEMPLATES_SHA256  templates.tgz" | sha256sum -c - \
  && mkdir templates \
  && tar -xzf templates.tgz -C templates --strip-components=1 --no-same-owner
RUN node fetch.mjs "https://github.com/sullo/nikto/archive/refs/tags/$NIKTO_VERSION.tar.gz" nikto.tgz \
  && echo "$NIKTO_SHA256  nikto.tgz" | sha256sum -c - \
  && mkdir nikto \
  && tar -xzf nikto.tgz -C nikto --strip-components=1 --no-same-owner
ENV SSH_AUDIT_VERSION=4.0.0 SSH_AUDIT_SHA256=2443cf02146ad109343a4faf3d70d1367df569a06e5f1a868d306320acacce3b \
  LYNIS_VERSION=3.1.7 LYNIS_SHA256=b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c
RUN node fetch.mjs "https://github.com/jtesta/ssh-audit/archive/refs/tags/v$SSH_AUDIT_VERSION.tar.gz" ssh-audit.tgz \
  && echo "$SSH_AUDIT_SHA256  ssh-audit.tgz" | sha256sum -c - \
  && mkdir ssh-audit \
  && tar -xzf ssh-audit.tgz -C ssh-audit --strip-components=1 --no-same-owner
# Not run here: the app fetches it, checks it again and runs it on the server it looks at. The app
# holds the same hash (src/scan/host-lynis.js).
RUN node fetch.mjs "https://downloads.cisofy.com/lynis/lynis-$LYNIS_VERSION.tar.gz" lynis.tgz \
  && echo "$LYNIS_SHA256  lynis.tgz" | sha256sum -c -
# The hashes are those of trivy_0.77.0_checksums.txt of the release. Its vulnerability database is
# not in the image: the scanner downloads it into its volume (trivy-run.js).
ENV TRIVY_VERSION=0.77.0 \
  TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 \
  TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
RUN arch="$(dpkg --print-architecture)" \
  && case "$arch" in amd64) name=Linux-64bit sum="$TRIVY_SHA256_AMD64" ;; arm64) name=Linux-ARM64 sum="$TRIVY_SHA256_ARM64" ;; *) exit 1 ;; esac \
  && node fetch.mjs "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_$name.tar.gz" trivy.tgz \
  && echo "$sum  trivy.tgz" | sha256sum -c - \
  && tar -xzf trivy.tgz --no-same-owner trivy
# ZAP: the core package (the hash of the release page) and the automation add-on (the hash of
# ZapVersions-2.17.xml of zaproxy/zap-admin).
ENV ZAP_VERSION=2.17.1 ZAP_SHA256=2701b3e6b2df74d6c68af6aa3a1bbe0185eb3ba56c304fd48e921c4beefa5070 \
  ZAP_AUTOMATION_VERSION=0.62.0 ZAP_AUTOMATION_SHA256=ea47570f309db7a816c9d68c0c60060f7159bb3e89770df3d4dbb9f4574d45a6
RUN node fetch.mjs "https://github.com/zaproxy/zaproxy/releases/download/v$ZAP_VERSION/ZAP_${ZAP_VERSION}_Core.zip" zap.zip \
  && echo "$ZAP_SHA256  zap.zip" | sha256sum -c - \
  && unzip -q zap.zip \
  && mv "ZAP_$ZAP_VERSION" zap \
  && mv "zap/zap-$ZAP_VERSION.jar" zap/zap.jar \
  && node fetch.mjs "https://github.com/zaproxy/zap-extensions/releases/download/automation-v$ZAP_AUTOMATION_VERSION/automation-beta-$ZAP_AUTOMATION_VERSION.zap" zap/plugin/automation.zap \
  && echo "$ZAP_AUTOMATION_SHA256  zap/plugin/automation.zap" | sha256sum -c -
# Only the add-ons for a spider, the passive scan, the plan and the report stay; ZAP does not start
# without callhome, which -silent keeps quiet. So no active scan rules, fuzzers, forced browsing, ajax
# spider, browsers, OAST, scripts or HUD. The one active rule inside the program itself is taken out.
RUN for file in zap/plugin/*; do \
    case "${file##*/}" in automation.zap|callhome-*|commonlib-*|database-*|network-*|pscan-*|pscanrules-*|reports-*|spider-*) ;; *) rm "$file" ;; esac; \
  done \
  && rm zap/lang/Messages_* zap/zap.bat zap/zap.sh zap/zap.ico \
  && zip -q -d zap/zap.jar 'org/zaproxy/zap/extension/ascan/ScriptsActiveScanner*.class'

# What is picked, and why, is at the top of this script.
COPY package.json filter-templates.js ./
RUN node filter-templates.js templates nuclei-templates nikto/program

# A Java runtime with only the parts ZAP needs, and the proof that ZAP holds no active scan rule: the
# build fails when it finds one.
FROM node:24-slim AS java
RUN apt-get update \
  && apt-get install -y --no-install-recommends openjdk-17-jdk-headless binutils \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN jlink --strip-debug --no-man-pages --no-header-files --compress=2 --output jre --add-modules \
  java.base,java.compiler,java.datatransfer,java.desktop,java.instrument,java.logging,java.management,java.naming,java.net.http,java.prefs,java.rmi,java.scripting,java.security.jgss,java.security.sasl,java.sql,java.transaction.xa,java.xml,jdk.crypto.ec,jdk.net,jdk.unsupported,jdk.xml.dom,jdk.zipfs
COPY NoActiveRules.java ./
COPY --from=downloads /build/zap zap
RUN javac -d check NoActiveRules.java && jre/bin/java -cp check NoActiveRules zap
# ZAP runs on when one of its parts cannot start, even the one that sends everything through the proxy.
# So it is started once here: the build fails when anything of it did not load.
RUN echo '{"env":{"contexts":[{"name":"site","urls":["http://localhost/"]}]},"jobs":[]}' > plan.yaml \
  && mkdir /tmp/smoke \
  && jre/bin/java -Djava.awt.headless=true -Duser.home=/tmp/smoke -jar zap/zap.jar -cmd -silent -installdir /build/zap \
    -dir /tmp/smoke/zap -autorun /build/plan.yaml \
  && ! grep -E 'Failed to initialise|NoClassDefFoundError|ClassNotFoundException' /tmp/smoke/zap/zap.log

FROM node:24-slim
# nmap; what testssl.sh needs: openssl, hexdump (bsdextrautils), ps (procps) and drill (it wants a
# DNS program even when it never asks one); the Perl that Nikto needs, with TLS and XML::Writer; and
# the Python that ssh-audit needs; ca-certificates for Trivy's download.
RUN apt-get update \
  && apt-get install -y --no-install-recommends nmap openssl ca-certificates bsdextrautils procps ldnsutils \
    perl libnet-ssleay-perl libxml-writer-perl python3 \
  && rm -rf /var/lib/apt/lists/*
COPY --from=downloads /build/nuclei /usr/local/bin/nuclei
COPY --from=downloads /build/trivy /usr/local/bin/trivy
COPY --from=downloads /build/nuclei-templates /opt/nuclei-templates
COPY --from=downloads /build/nikto/program /opt/nikto
COPY --from=downloads /build/nikto/COPYING /opt/nikto/COPYING
COPY --from=downloads /build/ssh-audit/src /opt/ssh-audit/src
COPY --from=downloads /build/ssh-audit/LICENSE /opt/ssh-audit/LICENSE
COPY ssh-audit-paced.py /opt/ssh-audit/paced.py
COPY --from=java /build/jre /opt/jre
COPY --from=java /build/check /opt/zap-check
COPY --from=downloads /build/zap /opt/zap
COPY --from=downloads /build/lynis.tgz /opt/assets/lynis.tgz
# testssl.sh from the source of its release, checked against a fixed hash. The programs that come with
# it (bin/) are left out: it uses the system's openssl and its own sockets.
ENV TESTSSL_VERSION=3.2.5 TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779
RUN node -e "fetch('https://github.com/testssl/testssl.sh/archive/refs/tags/v'+process.env.TESTSSL_VERSION+'.tar.gz').then(async (r) => { if (!r.ok) throw new Error(r.status); require('node:fs').writeFileSync('/tmp/testssl.tgz', Buffer.from(await r.arrayBuffer())); })" \
  && echo "$TESTSSL_SHA256  /tmp/testssl.tgz" | sha256sum -c - \
  && mkdir /opt/testssl \
  && tar -xzf /tmp/testssl.tgz -C /opt/testssl --strip-components=1 --no-same-owner \
    "testssl.sh-$TESTSSL_VERSION/testssl.sh" "testssl.sh-$TESTSSL_VERSION/etc" "testssl.sh-$TESTSSL_VERSION/LICENSE" \
  && rm /tmp/testssl.tgz
# Its request to a proxy ends lines with a bare LF, which the scope proxy (node:http) refuses.
RUN sed -i 's|HTTP/1\.0\\n\\n|HTTP/1.0\\r\\n\\r\\n|g' /opt/testssl/testssl.sh \
  && test "$(grep -cF 'HTTP/1.0\r\n\r\n' /opt/testssl/testssl.sh)" = 2
WORKDIR /app
COPY package.json *.js ./
# The token is written here. The app mounts the same volume read only, as the same user.
RUN mkdir /shared && chown node:node /shared && chmod 0700 /shared
# Trivy's vulnerability database. A new volume takes this owner.
RUN mkdir /trivy && chown node:node /trivy && chmod 0700 /trivy
USER node
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8090/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
CMD ["node", "server.js"]
