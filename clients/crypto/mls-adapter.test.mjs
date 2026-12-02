import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CANDIDATE_PROFILE,
  PRODUCTION_APPROVED,
  MlsCandidateClient,
  PeerIdentityChangedError,
  PeerTrustStore,
  UnverifiedPeerError,
  computeKeyFingerprint,
  decodeBase64Url,
  encodeBase64Url,
} from './mls-adapter.mjs';

const CREATED = '2026-12-02T10:00:00Z';
const EXPIRES = '2026-12-02T11:00:00Z';

function makeDirectoryEntry(client, keyId, identityVersion = 1) {
  return {
    address: client.address,
    tenant_id: client.tenantId,
    user_id: client.userId,
    postman_id: client.postmanId,
    device_id: client.deviceId,
    key_id: keyId,
    identity_version: identityVersion,
    encryption_profile: CANDIDATE_PROFILE,
    public_key_package: client.publicKeyPackageBase64Url,
  };
}

async function createPair() {
  const alice = await MlsCandidateClient.create({
    tenantId: '10000000-0000-4000-8000-000000000001',
    userId: '10000000-0000-4000-8000-000000000011',
    postmanId: '10000000-0000-4000-8000-000000000021',
    deviceId: '10000000-0000-4000-8000-000000000031',
    address: 'alice@tenant-a.example',
  });
  const bob = await MlsCandidateClient.create({
    tenantId: '20000000-0000-4000-8000-000000000002',
    userId: '20000000-0000-4000-8000-000000000012',
    postmanId: '20000000-0000-4000-8000-000000000022',
    deviceId: '20000000-0000-4000-8000-000000000032',
    address: 'bob@tenant-b.example',
  });
  const aliceKeyId = '10000000-0000-4000-8000-000000000041';
  const bobKeyId = '20000000-0000-4000-8000-000000000042';
  return {
    alice,
    bob,
    aliceKeyId,
    bobKeyId,
    aliceEntry: makeDirectoryEntry(alice, aliceKeyId),
    bobEntry: makeDirectoryEntry(bob, bobKeyId),
  };
}

test('candidate adapter reports productionApproved false and matches domain-separated fingerprint', async () => {
  assert.equal(PRODUCTION_APPROVED, false);
  const { alice } = await createPair();
  const recomputed = await computeKeyFingerprint({
    tenantId: alice.tenantId,
    userId: alice.userId,
    deviceId: alice.deviceId,
    profile: CANDIDATE_PROFILE,
    publicKeyBytes: alice.publicKeyPackageBytes,
  });
  assert.equal(alice.fingerprintHex, recomputed);
  assert.match(alice.fingerprintHex, /^[0-9a-f]{64}$/);
  assert.ok(alice.publicKeyPackageBytes.length >= 32 && alice.publicKeyPackageBytes.length <= 4096);
});

test('first-contact send fails closed until peer fingerprint is verified out of band', async () => {
  const { alice, bobEntry } = await createPair();
  const aliceTrust = new PeerTrustStore();

  await assert.rejects(
    () =>
      alice.sealFirstMessage({
        recipientEntry: bobEntry,
        trustStore: aliceTrust,
        conversationId: crypto.randomUUID(),
        clientMessageId: crypto.randomUUID(),
        plaintext: 'Unverified message must never seal',
        createdAt: CREATED,
        expiresAt: EXPIRES,
      }),
    UnverifiedPeerError,
  );
});

test('verified two-tenant exchange seals without plaintext leakage and supports follow-up and reply', async () => {
  const { alice, bob, aliceKeyId, bobKeyId, aliceEntry, bobEntry } = await createPair();
  const aliceTrust = new PeerTrustStore();
  const bobTrust = new PeerTrustStore();
  aliceTrust.trustOutOfBand(bob.address, bob.fingerprintHex);
  bobTrust.trustOutOfBand(alice.address, alice.fingerprintHex);

  const conversationId = crypto.randomUUID();
  const canary1 = `CANARY-FIRST-${crypto.randomUUID()}`;
  const msg1Id = crypto.randomUUID();

  const envelope1 = await alice.sealFirstMessage({
    recipientEntry: bobEntry,
    trustStore: aliceTrust,
    conversationId,
    clientMessageId: msg1Id,
    plaintext: canary1,
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });

  const envelopeJson1 = JSON.stringify(envelope1);
  assert.equal(envelope1.version, 'amdn-envelope/1');
  assert.equal(envelope1.payload.encryption_profile, CANDIDATE_PROFILE);
  assert.ok(!envelopeJson1.includes(canary1), 'plaintext canary must not appear in SubmitMessage JSON');
  const sealed1 = decodeBase64Url(envelope1.payload.ciphertext);
  assert.ok(!Buffer.from(sealed1).includes(Buffer.from(canary1, 'utf8')), 'plaintext canary must not appear in ciphertext');

  const opened1 = await bob.openSealedBundle({
    senderEntry: aliceEntry,
    trustStore: bobTrust,
    conversationId,
    clientMessageId: msg1Id,
    expiresAt: EXPIRES,
    recipientKeyId: bobKeyId,
    sealedBytes: sealed1,
  });
  assert.equal(opened1, canary1);

  // Follow-up from Alice and reply from Bob on the established MLS session.
  const canary2 = `CANARY-FOLLOWUP-${crypto.randomUUID()}`;
  const msg2Id = crypto.randomUUID();
  const envelope2 = await alice.sealFollowUpMessage({
    recipientEntry: bobEntry,
    trustStore: aliceTrust,
    conversationId,
    clientMessageId: msg2Id,
    plaintext: canary2,
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });
  assert.ok(!JSON.stringify(envelope2).includes(canary2));
  const opened2 = await bob.openSealedBundle({
    senderEntry: aliceEntry,
    trustStore: bobTrust,
    conversationId,
    clientMessageId: msg2Id,
    expiresAt: EXPIRES,
    recipientKeyId: bobKeyId,
    sealedBytes: decodeBase64Url(envelope2.payload.ciphertext),
  });
  assert.equal(opened2, canary2);

  const replyCanary = `CANARY-REPLY-${crypto.randomUUID()}`;
  const replyId = crypto.randomUUID();
  const replyEnvelope = await bob.sealFollowUpMessage({
    recipientEntry: aliceEntry,
    trustStore: bobTrust,
    conversationId,
    clientMessageId: replyId,
    plaintext: replyCanary,
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });
  const openedReply = await alice.openSealedBundle({
    senderEntry: bobEntry,
    trustStore: aliceTrust,
    conversationId,
    clientMessageId: replyId,
    expiresAt: EXPIRES,
    recipientKeyId: aliceKeyId,
    sealedBytes: decodeBase64Url(replyEnvelope.payload.ciphertext),
  });
  assert.equal(openedReply, replyCanary);
});

test('provider key substitution and device replacement fail closed until explicit OOB re-verification', async () => {
  const { alice, bob, bobEntry } = await createPair();
  const aliceTrust = new PeerTrustStore();
  aliceTrust.trustOutOfBand(bob.address, bob.fingerprintHex);

  // Simulate recipient replacing device & key package.
  const bobReplacement = await MlsCandidateClient.create({
    tenantId: bob.tenantId,
    userId: bob.userId,
    postmanId: bob.postmanId,
    deviceId: '20000000-0000-4000-8000-000000000099',
    address: bob.address,
  });
  const replacedEntry = makeDirectoryEntry(bobReplacement, '20000000-0000-4000-8000-000000000098', 2);

  // Provider returning replaced key package fails closed against Alice's old pin.
  await assert.rejects(
    () =>
      alice.sealFirstMessage({
        recipientEntry: replacedEntry,
        trustStore: aliceTrust,
        conversationId: crypto.randomUUID(),
        clientMessageId: crypto.randomUUID(),
        plaintext: 'Must not encrypt to unverified replacement key',
        createdAt: CREATED,
        expiresAt: EXPIRES,
      }),
    PeerIdentityChangedError,
  );

  // Even an established conversation refuses to reuse old session after key change + re-pin.
  const convId = crypto.randomUUID();
  await alice.sealFirstMessage({
    recipientEntry: bobEntry,
    trustStore: aliceTrust,
    conversationId: convId,
    clientMessageId: crypto.randomUUID(),
    plaintext: 'Initial message before rotation',
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });
  aliceTrust.trustOutOfBand(bob.address, bobReplacement.fingerprintHex);
  await assert.rejects(
    () =>
      alice.sealFollowUpMessage({
        recipientEntry: replacedEntry,
        trustStore: aliceTrust,
        conversationId: convId,
        clientMessageId: crypto.randomUUID(),
        plaintext: 'Old session must not carry across device replacement',
        createdAt: CREATED,
        expiresAt: EXPIRES,
      }),
    PeerIdentityChangedError,
  );

  // Starting a fresh conversation after explicit OOB re-verification succeeds.
  const freshConvId = crypto.randomUUID();
  const freshMsgId = crypto.randomUUID();
  const envelope = await alice.sealFirstMessage({
    recipientEntry: replacedEntry,
    trustStore: aliceTrust,
    conversationId: freshConvId,
    clientMessageId: freshMsgId,
    plaintext: 'Verified post-replacement message',
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });
  const bobTrust = new PeerTrustStore();
  bobTrust.trustOutOfBand(alice.address, alice.fingerprintHex);
  const decrypted = await bobReplacement.openSealedBundle({
    senderEntry: makeDirectoryEntry(alice, '10000000-0000-4000-8000-000000000041'),
    trustStore: bobTrust,
    conversationId: freshConvId,
    clientMessageId: freshMsgId,
    expiresAt: EXPIRES,
    recipientKeyId: '20000000-0000-4000-8000-000000000098',
    sealedBytes: decodeBase64Url(envelope.payload.ciphertext),
  });
  assert.equal(decrypted, 'Verified post-replacement message');
});

test('ciphertext tampering, AAD metadata mismatch, and unverified receiver sender fail closed', async () => {
  const { alice, bob, bobKeyId, aliceEntry, bobEntry } = await createPair();
  const aliceTrust = new PeerTrustStore();
  aliceTrust.trustOutOfBand(bob.address, bob.fingerprintHex);

  const conversationId = crypto.randomUUID();
  const clientMessageId = crypto.randomUUID();
  const envelope = await alice.sealFirstMessage({
    recipientEntry: bobEntry,
    trustStore: aliceTrust,
    conversationId,
    clientMessageId,
    plaintext: 'Integrity-bound message',
    createdAt: CREATED,
    expiresAt: EXPIRES,
  });
  const sealed = decodeBase64Url(envelope.payload.ciphertext);

  // Receiver without OOB pin for sender fails closed.
  await assert.rejects(
    () =>
      bob.openSealedBundle({
        senderEntry: aliceEntry,
        trustStore: new PeerTrustStore(),
        conversationId,
        clientMessageId,
        expiresAt: EXPIRES,
        recipientKeyId: bobKeyId,
        sealedBytes: sealed,
      }),
    UnverifiedPeerError,
  );

  const bobTrust = new PeerTrustStore();
  bobTrust.trustOutOfBand(alice.address, alice.fingerprintHex);

  // Tampered metadata (clientMessageId or expiresAt) fails AAD check.
  await assert.rejects(() =>
    bob.openSealedBundle({
      senderEntry: aliceEntry,
      trustStore: bobTrust,
      conversationId,
      clientMessageId: crypto.randomUUID(),
      expiresAt: EXPIRES,
      recipientKeyId: bobKeyId,
      sealedBytes: sealed,
    }),
  );

  // Tampered ciphertext byte fails AEAD decryption.
  const tampered = new Uint8Array(sealed);
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() =>
    bob.openSealedBundle({
      senderEntry: aliceEntry,
      trustStore: bobTrust,
      conversationId,
      clientMessageId,
      expiresAt: EXPIRES,
      recipientKeyId: bobKeyId,
      sealedBytes: tampered,
    }),
  );

  // Non-canonical base64url is rejected.
  assert.throws(() => decodeBase64Url('AA=='));
  assert.throws(() => decodeBase64Url('AB')); // non-zero trailing bits
  assert.equal(encodeBase64Url(decodeBase64Url('AAEC')), 'AAEC');
});
