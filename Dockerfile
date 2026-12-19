FROM eclipse-temurin:17-jre-alpine

WORKDIR /app

# Copy Maven files and build
COPY pom.xml .
COPY src ./src

RUN mvn clean package -DskipTests

# Expose port 8080
EXPOSE 8080

CMD ["./target/com.cybershield.backend-java-0.0.1-SNAPSHOT.jar"]