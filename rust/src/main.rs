use cybershield_rust::{build_router, AppState};
use sqlx::postgres::PgPoolOptions;
use dotenvy::dotenv;
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenv().ok();

    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "cybershield_rust=info,tower_http=info".into()),
        )
        .init();

    // Database connection pool
    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://cybershield:cybershield@localhost:5432/cybershield".into());

    let pool = PgPoolOptions::new()
        .max_connections(20)
        .connect(&database_url)
        .await?;

    // Run migrations
    sqlx::migrate!("./migrations").run(&pool).await?;
    tracing::info!("Database migrations completed");

    let jwt_secret = std::env::var("JWT_SECRET")
        .unwrap_or_else(|_| "cybershield-super-secret-key-change-in-production".into());

    let state = Arc::new(AppState {
        db: pool,
        jwt_secret,
    });

    // Build the application router
    let app = build_router(state.clone());

    let port = std::env::var("PORT").unwrap_or_else(|_| "8081".into());
    let addr = format!("0.0.0.0:{}", port);

    tracing::info!("CyberShield AI API starting on {}", addr);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}
