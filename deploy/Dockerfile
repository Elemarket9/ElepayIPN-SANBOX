# ELEPAY IPN sandbox: engine (pinned submodule) + sandbox signer, admin and client, in one runtime image.
FROM maven:3-eclipse-temurin-25 AS build
WORKDIR /src
COPY engine engine
RUN cd engine && mvn -B -q package -DskipTests -pl ipn-app -am && mvn -B -q install -DskipTests -pl ipn-kernel,ipn-proof,ipn-iso20022 -am
COPY signer signer
COPY admin admin
COPY client client
COPY dashboard dashboard
RUN for m in signer admin client dashboard; do (cd $m && mvn -B -q package -Dmaven.test.skip); done

FROM eclipse-temurin:25-jdk-noble
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client openssl hostname && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --home-dir /var/lib/ipn --uid 10001 ipn
COPY --from=build /src/engine/ipn-app/target/ipn-app.jar /opt/ipn/engine/ipn-app.jar
COPY --from=build /src/engine/ipn-app/target/lib /opt/ipn/engine/lib
COPY --from=build /src/signer/target/sandbox-signer-*.jar /src/admin/target/sandbox-admin-*.jar /src/client/target/sandbox-client-*.jar /src/dashboard/target/sandbox-dashboard-*.jar /opt/ipn/sandbox/
COPY engine/ipn-schema/src/main/resources/db/migration /opt/ipn/migrations
COPY runtime /opt/ipn/runtime
COPY sql /opt/ipn/sql
COPY kit /opt/ipn/kit
COPY ops /opt/ipn/ops
RUN mkdir -p /var/lib/ipn/state && chown ipn:ipn /var/lib/ipn/state
USER ipn
WORKDIR /var/lib/ipn
ENTRYPOINT ["/opt/ipn/runtime/container-entrypoint.sh"]
