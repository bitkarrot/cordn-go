import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const [typescriptRoot, databasePath, manifestPath, appendsPath] =
  process.argv.slice(2);
if (!typescriptRoot || !databasePath || !manifestPath || !appendsPath) {
  throw new Error(
    "usage: node read-ts.mjs <cordn-ts-root> <db> <manifest.json> <appends.json>",
  );
}
const importTs = (relativePath) =>
  import(pathToFileURL(path.join(typescriptRoot, relativePath)).href);
const [{ SqliteCoordinatorStorage }, { encodeKeyPackage, encodeWelcome }] =
  await Promise.all([
    importTs("packages/coordinator/src/storage/sqliteStorage.ts"),
    importTs("packages/core/src/index.ts"),
  ]);
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const appends = JSON.parse(fs.readFileSync(appendsPath, "utf8"));
const storage = new SqliteCoordinatorStorage({ path: databasePath });
const bytes = (hex) => Buffer.from(hex, "hex");

const keyPackages = storage.listAllKeyPackages();
assert.equal(keyPackages.length, manifest.key_packages.length, "key package count");
for (const expected of manifest.key_packages) {
  const actual = storage.getKeyPackage(expected.key_package_ref);
  assert.ok(actual, `key package ${expected.key_package_ref}`);
  assert.equal(actual.stablePubkey, expected.stable_pubkey);
  assert.equal(actual.keyPackageRef, expected.key_package_ref);
  assert.equal(actual.isLastResort, expected.is_last_resort === 1);
  assert.equal(actual.publishedAt, expected.published_at);
  assert.deepEqual(actual.publicationEvent, expected.publication_event);
  assert.deepEqual(
    Buffer.from(encodeKeyPackage(actual.keyPackage)),
    bytes(expected.key_package_bytes_hex),
    "key package bytes",
  );
}

for (const expected of manifest.welcomes) {
  const records = storage.fetchPendingWelcomes(expected.target_stable_pubkey, []);
  const actual = records.find(
    (record) =>
      record.keyPackageReference === expected.key_package_reference &&
      record.createdAt === expected.created_at,
  );
  assert.ok(actual, "welcome record");
  assert.equal(actual.joinAfterCursor ?? null, expected.join_after_cursor);
  assert.deepEqual(
    Buffer.from(encodeWelcome(actual.welcome)),
    bytes(expected.welcome_bytes_hex),
    "welcome bytes",
  );
}

for (const expected of manifest.join_requests) {
  const records = storage.fetchPendingJoinRequests(expected.group_id, []);
  const actual = records.find(
    (record) =>
      record.requesterStablePubkey === expected.requester_stable_pubkey &&
      record.createdAt === expected.created_at,
  );
  assert.ok(actual, `join request for ${expected.group_id}`);
  assert.equal(actual.keyPackageRef, expected.key_package_ref);
}

for (const expected of manifest.group_messages) {
  const records = storage.fetchGroupMessages({ groupId: expected.group_id });
  const actual = records.find((record) => record.cursor === expected.cursor);
  assert.ok(actual, `message ${expected.group_id}/${expected.cursor}`);
  assert.equal(actual.createdAt, expected.created_at);
  assert.deepEqual(Buffer.from(actual.opaqueMessage), bytes(expected.opaque_message_hex));
}

for (const expected of manifest.group_routing) {
  assert.deepEqual(storage.getGroupRouting(expected.group_id), {
    groupId: expected.group_id,
    lastMessageCursor: expected.last_message_cursor,
  });
}

const rustAppend = appends.rust;
const rustMessages = storage.fetchGroupMessages({ groupId: rustAppend.group_id });
assert.equal(rustMessages.length, 1, "Rust-appended message count");
assert.equal(rustMessages[0].cursor, rustAppend.cursor);
assert.equal(rustMessages[0].createdAt, rustAppend.created_at);
assert.deepEqual(
  Buffer.from(rustMessages[0].opaqueMessage),
  bytes(rustAppend.opaque_message_hex),
  "Rust-appended opaque message",
);
assert.deepEqual(storage.getGroupRouting(rustAppend.group_id), {
  groupId: rustAppend.group_id,
  lastMessageCursor: rustAppend.cursor,
});

const typescriptAppend = appends.typescript;
const appended = storage.appendGroupMessage({
  groupId: typescriptAppend.group_id,
  opaqueMessage: bytes(typescriptAppend.opaque_message_hex),
  createdAt: typescriptAppend.created_at,
});
assert.equal(appended.cursor, typescriptAppend.cursor, "TypeScript append cursor");

storage.close();
console.log("TypeScript read Go/Rust data and appended to the Go-written database.");
