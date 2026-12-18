use cordn_core::{
    AppendGroupMessageParams, CoordinatorStorage, JoinRequestRecord, PublishedKeyPackageRecord,
    SqliteCoordinatorStorage, Synchronous, WelcomeQueueRecord,
};
use serde_json::Value;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: <new-db-path> <manifest-path>");
    assert!(
        !std::path::Path::new(&args[1]).exists(),
        "output must not already exist"
    );
    let manifest: Value = serde_json::from_slice(&std::fs::read(&args[2]).expect("read manifest"))
        .expect("parse manifest");
    let storage =
        SqliteCoordinatorStorage::open(Some(&args[1]), Synchronous::Full).expect("create DB");

    for record in manifest["key_packages"].as_array().unwrap() {
        storage
            .publish_key_package(PublishedKeyPackageRecord {
                sequence: None,
                stable_pubkey: record["stable_pubkey"].as_str().unwrap().into(),
                key_package_bytes: hex::decode(record["key_package_bytes_hex"].as_str().unwrap())
                    .unwrap(),
                key_package_ref: record["key_package_ref"].as_str().unwrap().into(),
                is_last_resort: record["is_last_resort"].as_i64().unwrap() != 0,
                published_at: record["published_at"].as_i64().unwrap(),
                publication_event: record["publication_event"].clone(),
            })
            .expect("write key package");
    }
    for record in manifest["welcomes"].as_array().unwrap() {
        storage
            .store_welcome(WelcomeQueueRecord {
                sequence: None,
                target_stable_pubkey: record["target_stable_pubkey"].as_str().unwrap().into(),
                key_package_reference: record["key_package_reference"].as_str().unwrap().into(),
                welcome_bytes: hex::decode(record["welcome_bytes_hex"].as_str().unwrap()).unwrap(),
                created_at: record["created_at"].as_i64().unwrap(),
                join_after_cursor: record["join_after_cursor"].as_i64(),
            })
            .expect("write welcome");
    }
    for record in manifest["join_requests"].as_array().unwrap() {
        storage
            .store_join_request(JoinRequestRecord {
                sequence: None,
                group_id: record["group_id"].as_str().unwrap().into(),
                requester_stable_pubkey: record["requester_stable_pubkey"].as_str().unwrap().into(),
                key_package_ref: record["key_package_ref"].as_str().unwrap().into(),
                created_at: record["created_at"].as_i64().unwrap(),
            })
            .expect("write join request");
    }
    for record in manifest["group_messages"].as_array().unwrap() {
        storage
            .append_group_message(AppendGroupMessageParams {
                group_id: record["group_id"].as_str().unwrap().into(),
                opaque_message: hex::decode(record["opaque_message_hex"].as_str().unwrap())
                    .unwrap(),
                created_at: record["created_at"].as_i64().unwrap(),
            })
            .expect("write group message");
    }
    drop(storage);
    println!("{}", args[1]);
}
