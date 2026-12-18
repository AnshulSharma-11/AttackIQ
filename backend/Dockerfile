# Two runtime targets from one build:  `api` (no scanner tools) and `worker` (nmap + nuclei, no HTTP server).
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -DskipTests package && cp target/sentinel-1.0.0.jar /app.jar

FROM eclipse-temurin:21-jre AS api
RUN useradd -r -u 10001 sentinel
COPY --from=build /app.jar /app/app.jar
USER sentinel
EXPOSE 8000
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]

FROM eclipse-temurin:21-jre AS worker
ARG NUCLEI_VERSION=3.3.7
RUN apt-get update && apt-get install -y --no-install-recommends nmap curl unzip ca-certificates \
 && A=$(dpkg --print-architecture) && curl -fsSL -o /tmp/n.zip \
    "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${A}.zip" \
 && unzip /tmp/n.zip nuclei -d /usr/local/bin && rm /tmp/n.zip && apt-get purge -y curl unzip && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 sentinel && mkdir -p /home/sentinel/.config/nuclei /home/sentinel/nuclei-templates && chown -R sentinel:sentinel /home/sentinel
COPY --from=build /app.jar /app/app.jar
USER sentinel
RUN nuclei -update-templates -silent || true
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=70", "-jar", "/app/app.jar", "--spring.profiles.active=worker"]
