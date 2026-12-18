// Run from the staged packages/cli so imports resolve against the TS lockfile.
import assert from "node:assert/strict";
import { encode, keyPackageEncoder } from "ts-mls";
import { decodeBase64, encodeBase64 } from "@cordn/core";
import { cordnClient } from "./src/coordinatorClient.ts";
import { parseConsumedKeyPackage } from "./src/utils/publishedKeyPackage.ts";
import {
  createActor,
  createKeyPackageRef,
  createThreeActorGroupScenario,
  processMessageBytes,
} from "../test-utils/src/testUtils.ts";

const [relay, serverPubkey, phase] = process.argv.slice(2);
assert.match(relay, /^ws:\/\/127\.0\.0\.1:\d+$/);
const clients = [];
function connect(actor) {
  const client = new cordnClient({
    privateKey: Buffer.from(actor.secretKey).toString("hex"),
    serverPubkey,
    relays: [relay],
    transportEncryption: "required",
  });
  clients.push(client);
  return client;
}

const gid = "group-alice-bob-carol";
const other = "second-group";
const post = (client, bytes, group = gid) =>
  client.PostGroupMessage({ gid: group, msg_64: encodeBase64(bytes) });

async function subscribe(client, groups) {
  const sub = await client.SubscribeManyGroupMessages({ groups });
  // Client cancellation rejects the outstanding MCP result.
  void sub.result.catch(() => {});
  const iterator = sub.stream[Symbol.asyncIterator]();
  return {
    async expect(group, cursor, bytes) {
      const { value, done } = await iterator.next();
      assert.equal(done, false);
      assert.equal(value.gid, group);
      assert.equal(value.cursor, cursor);
      assert.equal(value.msg_64, encodeBase64(bytes));
    },
    abort: sub.abort,
  };
}

async function exchange() {
  const scenario = await createThreeActorGroupScenario();
  const { alice, bob, carol, aliceApplicationBytes: first, bobApplicationBytes: second } = scenario;
  const a = connect(alice.actor);
  const b = connect(bob.actor);
  const c = connect(carol.actor);
  const publication = {
    kp_ref: scenario.bobKeyPackageRef,
    kp_64: encodeBase64(encode(keyPackageEncoder, bob.keyPackage)),
  };
  await assert.rejects(a.PublishKeyPackage(publication), /invalid key package identity/);
  const published = await b.PublishKeyPackage(publication);
  assert.equal(published.last_resort, false);
  const available = await a.ListAvailableKeyPackages();
  assert.deepEqual(available.keyPackages.map(kp => kp.kp_ref), [publication.kp_ref]);
  const target = { id: bob.actor.stablePubkey };
  const { keyPackage: taken } = await a.ConsumeKeyPackage(target);
  assert.equal(taken.pk, target.id);
  assert.equal(taken.kp_ref, publication.kp_ref);
  assert.equal(taken.at, published.at);
  assert.deepEqual(JSON.parse(taken.event.content).params.arguments, publication);
  assert.deepEqual(taken.event.tags[0], ["p", serverPubkey]);
  assert.match(taken.event.sig, /^[0-9a-f]{128}$/);
  assert.equal(taken.event.kind, 25910);
  const parsed = await parseConsumedKeyPackage({
    stablePubkey: taken.pk,
    publicationEvent: taken.event,
  });
  assert.equal(await createKeyPackageRef(parsed), publication.kp_ref);
  assert.equal((await a.ConsumeKeyPackage(target)).keyPackage, null);
  console.log("PASS signed ts-mls publication, identity rejection, verified one-time take");

  await b.PublishKeyPackage(publication);
  const request = { gid, kp_ref: publication.kp_ref };
  await assert.rejects(a.StoreJoinRequest(request), /unauthorized key package ref/);
  const requested = await b.StoreJoinRequest(request);
  const joins = await a.FetchManyPendingJoinRequests({ groups: [{ gid }, { gid: other }] });
  assert.deepEqual(joins.requests.map(j => [j.gid, j.pk, j.kp_ref, j.at]), [
    [gid, bob.actor.stablePubkey, publication.kp_ref, requested.at],
  ]);
  const joinsAfterAck = await a.FetchManyPendingJoinRequests({
    groups: [{ gid }, { gid: other }],
    consumed: [{ gid, pk: bob.actor.stablePubkey, at: requested.at }],
  });
  assert.deepEqual(joinsAfterAck.requests, []);
  await assert.rejects(a.RemoveKeyPackages({ kp_refs: [publication.kp_ref] }), /unauthorized key package ref/);
  assert.deepEqual((await b.RemoveKeyPackages({ kp_refs: [publication.kp_ref] })).kp_refs, [publication.kp_ref]);
  assert.deepEqual((await a.ListAvailableKeyPackages()).keyPackages, []);

  const welcome = { target_pk: bob.actor.stablePubkey, kp_ref: publication.kp_ref,
    welcome_64: encodeBase64(Uint8Array.of(0, 255)), after: 3 };
  const stored = await a.StoreWelcome(welcome);
  assert.equal((await a.StoreWelcome(welcome)).at, stored.at);
  assert.deepEqual((await c.FetchPendingWelcomes({})).welcomes, []);
  const inbox = await b.FetchPendingWelcomes({});
  assert.deepEqual(inbox.welcomes, [{
    kp_ref: publication.kp_ref, welcome_64: welcome.welcome_64, at: stored.at, after: 3,
  }]);
  assert.equal((await b.FetchPendingWelcomes({})).welcomes.length, 1);
  assert.deepEqual((await b.FetchPendingWelcomes({
    consumed: [{ kp_ref: publication.kp_ref, at: stored.at }],
  })).welcomes, []);
  console.log("PASS all key-package, welcome and join-request tools through stable/ephemeral clients");

  assert.equal((await post(a, first)).cursor, 1);
  assert.equal((await post(b, second)).cursor, 2);
  assert.equal((await post(a, first, other)).cursor, 1);
  const fetched = await b.FetchManyGroupMessages({ groups: [{ gid }] });
  assert.deepEqual(fetched.messages.map(m => m.cursor), [1, 2]);
  const decrypted = await processMessageBytes({
    state: bob.state,
    encodedMessage: decodeBase64(fetched.messages[0].msg_64),
  });
  assert.equal(decrypted.kind, "applicationMessage");
  assert.equal(new TextDecoder().decode(decrypted.message), "hello from alice");
  console.log("PASS encrypted post/fetch, Bob decrypted Alice's MLS message");

  const bulk = "bulk-group";
  const bulkBytes = new Uint8Array(49152).fill(7);
  const postedBulk = await post(a, bulkBytes, bulk);
  const bulkFetch = await b.FetchManyGroupMessages({ groups: [{ gid: bulk }] });
  assert.equal(bulkFetch.messages.length, 1);
  assert.equal(bulkFetch.messages[0].cursor, postedBulk.cursor);
  assert.equal(bulkFetch.messages[0].msg_64, encodeBase64(bulkBytes));
  console.log("PASS encrypted CEP-22 fragmented request and response");

  const [left, right] = await Promise.all([
    subscribe(b, [{ gid }, { gid: other, after: 1 }]),
    subscribe(c, [{ gid, after: 1 }]),
  ]);
  // Leave backlog unread while the publisher adds another record.
  assert.equal((await post(a, first)).cursor, 3);
  await left.expect(gid, 1, first);
  for (const stream of [left, right]) {
    await stream.expect(gid, 2, second);
    await stream.expect(gid, 3, first);
  }
  await right.abort("done");
  assert.equal((await post(a, second, other)).cursor, 2);
  await left.expect(other, 2, second);
  await left.abort("reconnect");
  await b.disconnect();
  assert.equal((await post(a, second)).cursor, 4);
  const resumed = await subscribe(connect(bob.actor), [{ gid, after: 3 }, { gid: other, after: 2 }]);
  await resumed.expect(gid, 4, second);
  assert.equal((await post(a, first)).cursor, 5);
  await resumed.expect(gid, 5, first);
  await resumed.abort("done");
  // A subsequent round trip lets the peer observe the final abort.
  const tail = await a.FetchManyGroupMessages({ groups: [{ gid, after: 4 }] });
  assert.deepEqual(tail.messages.map(m => m.cursor), [5]);
  console.log("PASS concurrent CEP-41 backlog/live, independent cursors, abort and resume");
}

try {
  if (phase === "restart") {
    const fresh = connect(createActor("fresh"));
    const retained = await fresh.FetchManyGroupMessages({ groups: [{ gid, after: 4 }, { gid: other, after: 1 }] });
    assert.deepEqual(retained.messages.map(m => [m.gid, m.cursor]), [[gid, 5], [other, 2]]);
    const bulk = await fresh.FetchManyGroupMessages({ groups: [{ gid: "bulk-group" }] });
    assert.equal(bulk.messages.length, 1);
    assert.equal(bulk.messages[0].msg_64, encodeBase64(new Uint8Array(49152).fill(7)));
    assert.equal((await post(fresh, Uint8Array.of(1), gid)).cursor, 6);
    assert.equal((await post(fresh, Uint8Array.of(1), "fresh-group")).cursor, 1);
    console.log("PASS SQLite restart, persisted MLS bytes/cursors, and stored offline cancellation");
  } else {
    await exchange();
  }
} catch (error) {
  console.error(error);
  process.exitCode = 1;
} finally {
  await Promise.allSettled(clients.map(c => c.disconnect()));
}
process.exit(process.exitCode ?? 0);
