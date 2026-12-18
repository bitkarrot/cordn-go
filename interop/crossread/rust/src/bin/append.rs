use cordn_core::{
    AppendGroupMessageParams, CoordinatorStorage, SqliteCoordinatorStorage, Synchronous,
};
use serde_json::Value;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: <db-path> <append-manifest>");
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(&args[2]).expect("read append manifest"))
            .expect("parse append manifest");
    let record = &manifest["rust"];
    let storage =
        SqliteCoordinatorStorage::open(Some(&args[1]), Synchronous::Full).expect("open Go DB");
    let appended = storage
        .append_group_message(AppendGroupMessageParams {
            group_id: record["group_id"].as_str().unwrap().into(),
            opaque_message: hex::decode(record["opaque_message_hex"].as_str().unwrap()).unwrap(),
            created_at: record["created_at"].as_i64().unwrap(),
        })
        .expect("append Rust message");
    assert_eq!(appended.cursor, record["cursor"].as_i64().unwrap());
    println!("Rust appended to Go-written database.");
}
