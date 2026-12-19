use axum::http::StatusCode;
pub use axum::Json;
use serde_json::{json, Value};

pub fn ok(data: Value) -> Json<Value> {
    Json(data)
}

pub fn err(status: StatusCode, message: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({
        "error": true,
        "message": message
    })))
}

pub fn created(data: Value) -> Json<Value> {
    Json(data)
}

// ============ SQLX ROW -> JSON ============
// sqlx query! records don't implement Serialize, so we convert PgRow to JSON.

use sqlx::Column;
use sqlx::Row;

pub fn rows_to_json(rows: &[sqlx::postgres::PgRow]) -> Vec<Value> {
    rows.iter().map(row_to_json).collect()
}

pub fn row_to_json(row: &sqlx::postgres::PgRow) -> Value {
    let mut map = serde_json::Map::new();
    for (i, col) in row.columns().iter().enumerate() {
        let name = <sqlx::postgres::PgColumn as sqlx::Column>::name(col).to_string();
        let type_name = <sqlx::postgres::PgTypeInfo as sqlx::TypeInfo>::name(col.type_info()).to_lowercase();
        let val: Value = match type_name.as_str() {
            "text" | "varchar" | "bpchar" | "name" => row
                .try_get::<String, _>(i)
                .map(Value::String)
                .unwrap_or(Value::Null),
            "int2" => row
                .try_get::<i16, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "int4" => row
                .try_get::<i32, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "int8" => row
                .try_get::<i64, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "float4" => row
                .try_get::<f32, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "float8" => row
                .try_get::<f64, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "bool" => row
                .try_get::<bool, _>(i)
                .map(|v| json!(v))
                .unwrap_or(Value::Null),
            "uuid" => row
                .try_get::<uuid::Uuid, _>(i)
                .map(|v| json!(v.to_string()))
                .unwrap_or(Value::Null),
            "timestamptz" | "timestamp" => row
                .try_get::<chrono::DateTime<chrono::Utc>, _>(i)
                .map(|v| json!(v.to_rfc3339()))
                .unwrap_or(Value::Null),
            "date" => row
                .try_get::<chrono::NaiveDate, _>(i)
                .map(|v| json!(v.to_string()))
                .unwrap_or(Value::Null),
            "jsonb" | "json" => row
                .try_get::<serde_json::Value, _>(i)
                .unwrap_or(Value::Null),
            "inet" => row
                .try_get::<std::net::IpAddr, _>(i)
                .map(|v| json!(v.to_string()))
                .unwrap_or(Value::Null),
            "bytea" => row
                .try_get::<Vec<u8>, _>(i)
                .map(|v| json!(hex::encode(v)))
                .unwrap_or(Value::Null),
            _ => Value::Null,
        };
        map.insert(name, val);
    }
    Value::Object(map)
}

