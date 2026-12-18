use cordn_core::{CoordinatorStorage, SqliteCoordinatorStorage, Synchronous};
use serde_json::Value;
use std::collections::HashSet;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(
        args.len(),
        4,
        "usage: <db-path> <manifest-path> <appends-path>"
    );
    let manifest: Value = serde_json::from_slice(&std::fs::read(&args[2]).expect("read manifest"))
        .expect("parse manifest");
    let appends: Value = serde_json::from_slice(&std::fs::read(&args[3]).expect("read appends"))
        .expect("parse appends");
    let storage =
        SqliteCoordinatorStorage::open(Some(&args[1]), Synchronous::Normal).expect("open Go DB");

    let expected_packages = manifest["key_packages"].as_array().unwrap();
    let packages = storage.list_all_key_packages(None).expect("list packages");
    assert_eq!(packages.len(), expected_packages.len(), "key package count");
    for expected in expected_packages {
        let reference = expected["key_package_ref"].as_str().unwrap();
        let actual = storage
            .get_key_package(reference)
            .expect("get package")
            .expect("package exists");
        assert_eq!(actual.stable_pubkey, expected["stable_pubkey"]);
        assert_eq!(actual.key_package_ref, expected["key_package_ref"]);
        assert_eq!(
            actual.key_package_bytes,
            hex::decode(expected["key_package_bytes_hex"].as_str().unwrap()).unwrap()
        );
        assert_eq!(
            actual.is_last_resort,
            expected["is_last_resort"].as_i64().unwrap() != 0
        );
        assert_eq!(actual.published_at, expected["published_at"]);
        assert_eq!(actual.publication_event, expected["publication_event"]);
    }

    for expected in manifest["welcomes"].as_array().unwrap() {
        let target = expected["target_stable_pubkey"].as_str().unwrap();
        let actual = storage
            .fetch_pending_welcomes(target, &[])
            .expect("fetch welcomes");
        let expected_bytes = hex::decode(expected["welcome_bytes_hex"].as_str().unwrap()).unwrap();
        let found = actual.iter().any(|record| {
            record.target_stable_pubkey == target
                && record.key_package_reference == expected["key_package_reference"]
                && record.welcome_bytes == expected_bytes
                && record.created_at == expected["created_at"].as_i64().unwrap()
                && record.join_after_cursor == expected["join_after_cursor"].as_i64()
        });
        assert!(found, "welcome row mismatch for {target}");
    }

    for expected in manifest["join_requests"].as_array().unwrap() {
        let group = expected["group_id"].as_str().unwrap();
        let actual = storage
            .fetch_pending_join_requests(group, &[])
            .expect("fetch join requests");
        let found = actual.iter().any(|record| {
            record.group_id == group
                && record.requester_stable_pubkey == expected["requester_stable_pubkey"]
                && record.key_package_ref == expected["key_package_ref"]
                && record.created_at == expected["created_at"].as_i64().unwrap()
        });
        assert!(found, "join request row mismatch for {group}");
    }

    let groups: HashSet<&str> = manifest["group_messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["group_id"].as_str().unwrap())
        .collect();
    for group in groups {
        let actual = storage
            .fetch_group_messages(group, None)
            .expect("fetch group messages");
        let expected: Vec<&Value> = manifest["group_messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|record| record["group_id"] == group)
            .collect();
        assert_eq!(actual.len(), expected.len(), "message count for {group}");
        for (record, expected) in actual.iter().zip(expected) {
            assert_eq!(record.cursor, expected["cursor"].as_i64().unwrap());
            assert_eq!(record.group_id, group);
            assert_eq!(
                record.opaque_message,
                hex::decode(expected["opaque_message_hex"].as_str().unwrap()).unwrap()
            );
            assert_eq!(record.created_at, expected["created_at"].as_i64().unwrap());
        }
        let routing = storage
            .get_group_routing(group)
            .expect("get routing")
            .expect("routing exists");
        let expected_routing = manifest["group_routing"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["group_id"] == group)
            .expect("routing manifest");
        assert_eq!(
            routing.last_message_cursor,
            expected_routing["last_message_cursor"].as_i64().unwrap()
        );
    }
    verify_append(&storage, &appends["rust"]);
    verify_append(&storage, &appends["typescript"]);

    println!("Rust SqliteCoordinatorStorage read Go/Rust/TypeScript records.");
}

fn verify_append(storage: &SqliteCoordinatorStorage, expected: &Value) {
    let group = expected["group_id"].as_str().unwrap();
    let records = storage
        .fetch_group_messages(group, None)
        .expect("fetch appended messages");
    assert_eq!(records.len(), 1, "appended message count for {group}");
    let record = &records[0];
    assert_eq!(record.cursor, expected["cursor"].as_i64().unwrap());
    assert_eq!(record.created_at, expected["created_at"].as_i64().unwrap());
    assert_eq!(
        record.opaque_message,
        hex::decode(expected["opaque_message_hex"].as_str().unwrap()).unwrap()
    );
    let routing = storage
        .get_group_routing(group)
        .expect("get appended routing")
        .expect("appended routing exists");
    assert_eq!(routing.last_message_cursor, record.cursor);
}
