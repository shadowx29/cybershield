# Multi-stage build — Java port (runs alongside the Rust backend)
FROM maven:3.9-eclipse-temurin-17-alpine AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -q dependency:go-offline -B
COPY src ./src
RUN mvn -q clean package -DskipTests -B

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
RUN apk add --no-cache wget
COPY --from=build /build/target/backend-java-0.1.0.jar app.jar
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=10 \
  CMD wget -q -O - http://localhost:8080/health > /dev/null || exit 1
ENTRYPOINT ["java", "-jar", "app.jar"]
