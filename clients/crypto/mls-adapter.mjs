// F2.5 candidate client MLS 1.0 adapter for amdn-mls-candidate/1.
// Candidate only (productionApproved = false): F0.3 E01-E06, F0.4 A01-A07,
// key-binding ceremonies and production cryptography approval remain open.
import {
  createApplicationMessage,
  createCommit,
  createGroup,
  defaultCapabilities,
  defaultLifetime,
  decodeMlsMessage,
  emptyPskIndex,
  encodeMlsMessage,
  generateKeyPackage,
  getCiphersuiteFromName,
  getCiphersuiteImpl,
  joinGroup,
  makePskIndex,
  processPrivateMessage,
  zeroOutUint8Array,
} from 'ts-mls';
import { defaultClientConfig } from 'ts-mls/clientConfig.js';

export const CANDIDATE_PROFILE = 'amdn-mls-candidate/1';
export const ENVELOPE_VERSION = 'amdn-envelope/1';
export const CONTENT_TYPE = 'application/octet-stream';
export const CIPHERSUITE = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
export const PRODUCTION_APPROVED = false;

const MAX_CIPHERTEXT_BYTES = 128 * 1024;
const MAX_PLAINTEXT_BYTES = 64 * 1024;
const MIN_KEY_PACKAGE_BYTES = 32;
const MAX_KEY_PACKAGE_BYTES = 4096;

const MAGIC_INITIAL = new Uint8Array([0x41, 0x4d, 0x44, 0x4e, 0x31]); // "AMDN1"
const MAGIC_FOLLOWUP = new Uint8Array([0x41, 0x4d, 0x44, 0x4e, 0x32]); // "AMDN2"

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const suitePromise = getCiphersuiteImpl(getCiphersuiteFromName(CIPHERSUITE));

const CANONICAL_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ZERO_UUID = '00000000-0000-0000-0000-000000000000';
const NORMALIZED_ADDRESS_RE =
  /^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const NUMERIC_TERMINAL_LABEL_RE = /(^|\.)([0-9]+|0x[0-9a-f]*)$/;
const FINGERPRINT_HEX_RE = /^[0-9a-f]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const UTC_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$/;

export class UnverifiedPeerError extends Error {
  constructor(message = 'Peer fingerprint must be verified out of band before sending or opening messages.') {
    super(message);
    this.name = 'UnverifiedPeerError';
  }
}

export class PeerIdentityChangedError extends Error {
  constructor(message = 'Peer device or messaging key changed; explicit out-of-band re-verification is required.') {
    super(message);
    this.name = 'PeerIdentityChangedError';
  }
}

function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function requireCanonicalUuid(value, name) {
  if (typeof value !== 'string' || !CANONICAL_UUID_RE.test(value) || value === ZERO_UUID) {
    throw new Error(`Invalid canonical UUID for ${name}.`);
  }
  return value;
}

function requireNormalizedAddress(address) {
  if (
    typeof address !== 'string' ||
    address.length < 5 ||
    address.length > 254 ||
    address.includes('..') ||
    !NORMALIZED_ADDRESS_RE.test(address)
  ) {
    throw new Error('Invalid normalized address.');
  }
  const domain = address.slice(address.indexOf('@') + 1);
  if (NUMERIC_TERMINAL_LABEL_RE.test(domain)) {
    throw new Error('Invalid normalized address domain.');
  }
  return address;
}

function requireUtcTimestamp(value, name) {
  if (typeof value !== 'string' || !UTC_TIME_RE.test(value) || Number.isNaN(Date.parse(value))) {
    throw new Error(`Invalid UTC RFC 3339 timestamp for ${name}.`);
  }
  return value;
}

export function encodeBase64Url(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new Error('Expected Uint8Array.');
  return Buffer.from(bytes).toString('base64url');
}

export function decodeBase64Url(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length % 4 === 1 || !BASE64URL_RE.test(text)) {
    throw new Error('Invalid canonical base64url encoding.');
  }
  const bytes = new Uint8Array(Buffer.from(text, 'base64url'));
  if (bytes.length === 0 || encodeBase64Url(bytes) !== text) {
    throw new Error('Non-canonical base64url encoding.');
  }
  return bytes;
}

function decodeExactMls(bytes, maxLen = MAX_CIPHERTEXT_BYTES) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > maxLen) {
    throw new Error('Invalid MLS wire size.');
  }
  const decoded = decodeMlsMessage(bytes, 0);
  if (!decoded || decoded[1] !== bytes.length) {
    throw new Error('Invalid or trailing MLS wire bytes.');
  }
  return decoded[0];
}

function encodeMlsWire(wireformat, value) {
  return encodeMlsMessage({ version: 'mls10', wireformat, ...value });
}

function credentialIdentityString(tenantId, userId, deviceId) {
  return `${requireCanonicalUuid(tenantId, 'tenantId')}/${requireCanonicalUuid(userId, 'userId')}/${requireCanonicalUuid(deviceId, 'deviceId')}`;
}

function decodeAndValidateKeyPackage(bytes, expectedCredentialIdentity) {
  if (bytes.length < MIN_KEY_PACKAGE_BYTES || bytes.length > MAX_KEY_PACKAGE_BYTES) {
    throw new Error('Public key package bytes outside 32..4096 range.');
  }
  const msg = decodeExactMls(bytes, MAX_KEY_PACKAGE_BYTES);
  if (msg.wireformat !== 'mls_key_package' || !msg.keyPackage?.leafNode?.credential) {
    throw new Error('Expected MLS key package.');
  }
  const leaf = msg.keyPackage.leafNode;
  if (leaf.credential.credentialType !== 'basic') {
    throw new Error('Unsupported MLS credential type.');
  }
  const identity = decoder.decode(leaf.credential.identity);
  if (identity !== expectedCredentialIdentity) {
    throw new Error('MLS key package credential does not match directory identity.');
  }
  return msg.keyPackage;
}

// Deterministic domain-separated SHA-256 fingerprint matching PostgreSQL migration 008
// (amdn_identity.preserve_identity_key) and C# MessagingKeyFingerprint.Compute.
export async function computeKeyFingerprint({ tenantId, userId, deviceId, profile = CANDIDATE_PROFILE, publicKeyBytes }) {
  requireCanonicalUuid(tenantId, 'tenantId');
  requireCanonicalUuid(userId, 'userId');
  requireCanonicalUuid(deviceId, 'deviceId');
  if (profile !== CANDIDATE_PROFILE) {
    throw new Error('Unsupported encryption profile.');
  }
  if (!(publicKeyBytes instanceof Uint8Array) || publicKeyBytes.length < MIN_KEY_PACKAGE_BYTES || publicKeyBytes.length > MAX_KEY_PACKAGE_BYTES) {
    throw new Error('Public key bytes must be 32..4096 bytes.');
  }
  const prefix = encoder.encode(`amdn-key-v1|${tenantId}|${userId}|${deviceId}|${profile}|`);
  const input = new Uint8Array(prefix.length + publicKeyBytes.length);
  input.set(prefix, 0);
  input.set(publicKeyBytes, prefix.length);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
  return Buffer.from(digest).toString('hex');
}

export async function validateDirectoryEntry(entry) {
  if (!entry || typeof entry !== 'object') throw new Error('Directory entry must be an object.');
  const address = requireNormalizedAddress(entry.address);
  const tenantId = requireCanonicalUuid(entry.tenant_id, 'tenant_id');
  const userId = requireCanonicalUuid(entry.user_id, 'user_id');
  const postmanId = requireCanonicalUuid(entry.postman_id, 'postman_id');
  const deviceId = requireCanonicalUuid(entry.device_id, 'device_id');
  const keyId = requireCanonicalUuid(entry.key_id, 'key_id');
  if (!Number.isSafeInteger(entry.identity_version) || entry.identity_version < 1) {
    throw new Error('Invalid identity_version.');
  }
  if (entry.encryption_profile !== CANDIDATE_PROFILE) {
    throw new Error('Unapproved encryption profile in directory entry.');
  }
  const publicKeyBytes = decodeBase64Url(entry.public_key_package);
  const credentialIdentity = credentialIdentityString(tenantId, userId, deviceId);
  const keyPackage = decodeAndValidateKeyPackage(publicKeyBytes, credentialIdentity);
  const fingerprintHex = await computeKeyFingerprint({
    tenantId,
    userId,
    deviceId,
    profile: entry.encryption_profile,
    publicKeyBytes,
  });
  return {
    address,
    tenantId,
    userId,
    postmanId,
    deviceId,
    keyId,
    identityVersion: entry.identity_version,
    profile: entry.encryption_profile,
    publicKeyBytes,
    credentialIdentity,
    keyPackage,
    signaturePublicKey: new Uint8Array(keyPackage.leafNode.signaturePublicKey),
    fingerprintHex,
  };
}

// Explicit out-of-band peer trust store. A provider directory response can NEVER
// create or silently update a pin; callers must verify fingerprints out of band.
export class PeerTrustStore {
  #pins = new Map();

  trustOutOfBand(address, fingerprintHex) {
    const normalized = requireNormalizedAddress(address);
    if (typeof fingerprintHex !== 'string' || !FINGERPRINT_HEX_RE.test(fingerprintHex)) {
      throw new Error('Fingerprint must be 64 lowercase hex characters.');
    }
    this.#pins.set(normalized, fingerprintHex);
  }

  async verifyDirectoryEntry(entry, expectedAddress) {
    const expected = requireNormalizedAddress(expectedAddress);
    const validated = await validateDirectoryEntry(entry);
    if (validated.address !== expected) {
      throw new PeerIdentityChangedError(
        `Directory entry address ${validated.address} does not match expected address ${expected}.`,
      );
    }
    const pinned = this.#pins.get(expected);
    if (!pinned) {
      throw new UnverifiedPeerError(`Address ${expected} has no out-of-band verified fingerprint.`);
    }
    if (pinned !== validated.fingerprintHex) {
      throw new PeerIdentityChangedError(
        `Verified fingerprint mismatch for ${expected}; explicit out-of-band re-verification required.`,
      );
    }
    return validated;
  }
}

function buildAad({
  conversationId,
  clientMessageId,
  senderTenantId,
  senderUserId,
  senderDeviceId,
  recipientTenantId,
  recipientUserId,
  recipientDeviceId,
  recipientKeyId,
  expiresAt,
}) {
  return encoder.encode(
    JSON.stringify([
      CANDIDATE_PROFILE,
      requireCanonicalUuid(conversationId, 'conversationId'),
      requireCanonicalUuid(clientMessageId, 'clientMessageId'),
      requireCanonicalUuid(senderTenantId, 'senderTenantId'),
      requireCanonicalUuid(senderUserId, 'senderUserId'),
      requireCanonicalUuid(senderDeviceId, 'senderDeviceId'),
      requireCanonicalUuid(recipientTenantId, 'recipientTenantId'),
      requireCanonicalUuid(recipientUserId, 'recipientUserId'),
      requireCanonicalUuid(recipientDeviceId, 'recipientDeviceId'),
      requireCanonicalUuid(recipientKeyId, 'recipientKeyId'),
      requireUtcTimestamp(expiresAt, 'expiresAt'),
    ]),
  );
}

function buildMlsConfig(trustedPins) {
  const map = new Map(trustedPins.map(([id, key]) => [id, new Uint8Array(key)]));
  return {
    ...defaultClientConfig,
    keyRetentionConfig: { retainKeysForGenerations: 10, retainKeysForEpochs: 0, maximumForwardRatchetSteps: 100 },
    authService: {
      async validateCredential(credential, signatureKey) {
        if (credential.credentialType !== 'basic') return false;
        const expected = map.get(decoder.decode(credential.identity));
        return expected !== undefined && bytesEqual(new Uint8Array(signatureKey), expected);
      },
    },
  };
}

function packInitialBundle(welcomeBytes, appBytes) {
  const total = MAGIC_INITIAL.length + 4 + welcomeBytes.length + appBytes.length;
  if (total > MAX_CIPHERTEXT_BYTES) throw new Error('Sealed MLS bundle exceeds 128 KiB ciphertext ceiling.');
  const out = new Uint8Array(total);
  out.set(MAGIC_INITIAL, 0);
  new DataView(out.buffer).setUint32(MAGIC_INITIAL.length, welcomeBytes.length, false);
  out.set(welcomeBytes, MAGIC_INITIAL.length + 4);
  out.set(appBytes, MAGIC_INITIAL.length + 4 + welcomeBytes.length);
  return out;
}

function packFollowUpBundle(appBytes) {
  const total = MAGIC_FOLLOWUP.length + appBytes.length;
  if (total > MAX_CIPHERTEXT_BYTES) throw new Error('Sealed MLS message exceeds 128 KiB ciphertext ceiling.');
  const out = new Uint8Array(total);
  out.set(MAGIC_FOLLOWUP, 0);
  out.set(appBytes, MAGIC_FOLLOWUP.length);
  return out;
}

function unpackBundle(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < MAGIC_INITIAL.length + 1 || bytes.length > MAX_CIPHERTEXT_BYTES) {
    throw new Error('Invalid sealed MLS bundle size.');
  }
  if (bytesEqual(bytes.subarray(0, MAGIC_INITIAL.length), MAGIC_INITIAL)) {
    if (bytes.length < MAGIC_INITIAL.length + 5) throw new Error('Truncated initial MLS bundle.');
    const welcomeLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(MAGIC_INITIAL.length, false);
    const appOffset = MAGIC_INITIAL.length + 4 + welcomeLen;
    if (welcomeLen === 0 || appOffset >= bytes.length) throw new Error('Malformed initial MLS bundle lengths.');
    return {
      kind: 'initial',
      welcomeBytes: bytes.subarray(MAGIC_INITIAL.length + 4, appOffset),
      appBytes: bytes.subarray(appOffset),
    };
  }
  if (bytesEqual(bytes.subarray(0, MAGIC_FOLLOWUP.length), MAGIC_FOLLOWUP)) {
    return {
      kind: 'followup',
      welcomeBytes: null,
      appBytes: bytes.subarray(MAGIC_FOLLOWUP.length),
    };
  }
  throw new Error('Unknown sealed MLS bundle header.');
}

// Client-side MLS 1.0 candidate device holding private key material strictly in private fields.
export class MlsCandidateClient {
  #tenantId;
  #userId;
  #postmanId;
  #deviceId;
  #address;
  #credentialIdentity;
  #keys;
  #publicKeyBytes;
  #fingerprintHex;
  #sessions = new Map();
  #activeConversations = new Set();

  static async create({ tenantId, userId, postmanId, deviceId, address }) {
    const client = new MlsCandidateClient();
    client.#tenantId = requireCanonicalUuid(tenantId, 'tenantId');
    client.#userId = requireCanonicalUuid(userId, 'userId');
    client.#postmanId = requireCanonicalUuid(postmanId, 'postmanId');
    client.#deviceId = requireCanonicalUuid(deviceId, 'deviceId');
    client.#address = requireNormalizedAddress(address);
    client.#credentialIdentity = credentialIdentityString(tenantId, userId, deviceId);

    const impl = await suitePromise;
    client.#keys = await generateKeyPackage(
      { credentialType: 'basic', identity: encoder.encode(client.#credentialIdentity) },
      defaultCapabilities(),
      defaultLifetime,
      [],
      impl,
    );
    client.#publicKeyBytes = encodeMlsWire('mls_key_package', { keyPackage: client.#keys.publicPackage });
    client.#fingerprintHex = await computeKeyFingerprint({
      tenantId: client.#tenantId,
      userId: client.#userId,
      deviceId: client.#deviceId,
      profile: CANDIDATE_PROFILE,
      publicKeyBytes: client.#publicKeyBytes,
    });
    return client;
  }

  get tenantId() { return this.#tenantId; }
  get userId() { return this.#userId; }
  get postmanId() { return this.#postmanId; }
  get deviceId() { return this.#deviceId; }
  get address() { return this.#address; }
  get publicKeyPackageBytes() { return new Uint8Array(this.#publicKeyBytes); }
  get publicKeyPackageBase64Url() { return encodeBase64Url(this.#publicKeyBytes); }
  get fingerprintHex() { return this.#fingerprintHex; }

  #selfSignaturePublicKey() {
    return new Uint8Array(this.#keys.publicPackage.leafNode.signaturePublicKey);
  }

  async #exclusive(conversationId, operation) {
    if (this.#activeConversations.has(conversationId)) {
      throw new Error('Concurrent MLS operation on the same conversation.');
    }
    this.#activeConversations.add(conversationId);
    try {
      return await operation();
    } finally {
      this.#activeConversations.delete(conversationId);
    }
  }

  async sealFirstMessage({
    expectedRecipientAddress,
    recipientEntry,
    trustStore,
    conversationId,
    clientMessageId,
    plaintext,
    createdAt,
    expiresAt,
  }) {
    if (!(trustStore instanceof PeerTrustStore)) throw new Error('PeerTrustStore is required.');
    requireCanonicalUuid(conversationId, 'conversationId');
    requireCanonicalUuid(clientMessageId, 'clientMessageId');
    requireUtcTimestamp(createdAt, 'createdAt');
    requireUtcTimestamp(expiresAt, 'expiresAt');
    return this.#exclusive(conversationId, async () => {
      if (this.#sessions.has(conversationId)) {
        throw new Error('Conversation already initialized; use sealFollowUpMessage or a new conversation.');
      }
      const plaintextBytes = this.#encodePlaintext(plaintext);
      const peer = await trustStore.verifyDirectoryEntry(recipientEntry, expectedRecipientAddress);
      const impl = await suitePromise;
      const config = buildMlsConfig([
        [this.#credentialIdentity, this.#selfSignaturePublicKey()],
        [peer.credentialIdentity, peer.signaturePublicKey],
      ]);

      const initial = await createGroup(
        encoder.encode(conversationId),
        this.#keys.publicPackage,
        this.#keys.privatePackage,
        [],
        impl,
        config,
      );
      const commit = await createCommit(
        { state: initial, cipherSuite: impl },
        { extraProposals: [{ proposalType: 'add', add: { keyPackage: peer.keyPackage } }], ratchetTreeExtension: true },
      );
      commit.consumed.forEach(zeroOutUint8Array);
      const welcomeBytes = encodeMlsWire('mls_welcome', { welcome: commit.welcome });

      const aad = buildAad({
        conversationId,
        clientMessageId,
        senderTenantId: this.#tenantId,
        senderUserId: this.#userId,
        senderDeviceId: this.#deviceId,
        recipientTenantId: peer.tenantId,
        recipientUserId: peer.userId,
        recipientDeviceId: peer.deviceId,
        recipientKeyId: peer.keyId,
        expiresAt,
      });
      const app = await createApplicationMessage(commit.newState, plaintextBytes, impl, aad);
      app.consumed.forEach(zeroOutUint8Array);
      const appBytes = encodeMlsWire('mls_private_message', { privateMessage: app.privateMessage });
      const sealedBytes = packInitialBundle(welcomeBytes, appBytes);

      this.#sessions.set(conversationId, {
        state: app.newState,
        peerAddress: peer.address,
        peerCredentialIdentity: peer.credentialIdentity,
        peerDeviceId: peer.deviceId,
        peerKeyId: peer.keyId,
        peerFingerprintHex: peer.fingerprintHex,
      });

      return this.#buildSubmitEnvelope({
        clientMessageId,
        conversationId,
        peer,
        createdAt,
        expiresAt,
        sealedBytes,
      });
    });
  }

  async sealFollowUpMessage({
    expectedRecipientAddress,
    recipientEntry,
    trustStore,
    conversationId,
    clientMessageId,
    plaintext,
    createdAt,
    expiresAt,
  }) {
    if (!(trustStore instanceof PeerTrustStore)) throw new Error('PeerTrustStore is required.');
    requireCanonicalUuid(conversationId, 'conversationId');
    requireCanonicalUuid(clientMessageId, 'clientMessageId');
    requireUtcTimestamp(createdAt, 'createdAt');
    requireUtcTimestamp(expiresAt, 'expiresAt');
    return this.#exclusive(conversationId, async () => {
      const session = this.#sessions.get(conversationId);
      if (!session) throw new Error('Conversation not initialized.');

      const peer = await trustStore.verifyDirectoryEntry(recipientEntry, expectedRecipientAddress);
      if (
        peer.address !== session.peerAddress ||
        peer.credentialIdentity !== session.peerCredentialIdentity ||
        peer.deviceId !== session.peerDeviceId ||
        peer.keyId !== session.peerKeyId ||
        peer.fingerprintHex !== session.peerFingerprintHex
      ) {
        throw new PeerIdentityChangedError(
          'Recipient device or key changed since conversation start; start a new conversation after out-of-band verification.',
        );
      }

      const plaintextBytes = this.#encodePlaintext(plaintext);
      const aad = buildAad({
        conversationId,
        clientMessageId,
        senderTenantId: this.#tenantId,
        senderUserId: this.#userId,
        senderDeviceId: this.#deviceId,
        recipientTenantId: peer.tenantId,
        recipientUserId: peer.userId,
        recipientDeviceId: peer.deviceId,
        recipientKeyId: peer.keyId,
        expiresAt,
      });
      const app = await createApplicationMessage(session.state, plaintextBytes, await suitePromise, aad);
      app.consumed.forEach(zeroOutUint8Array);
      session.state = app.newState;
      const sealedBytes = packFollowUpBundle(encodeMlsWire('mls_private_message', { privateMessage: app.privateMessage }));

      return this.#buildSubmitEnvelope({
        clientMessageId,
        conversationId,
        peer,
        createdAt,
        expiresAt,
        sealedBytes,
      });
    });
  }

  async openSealedBundle({
    expectedSenderAddress,
    senderEntry,
    trustStore,
    conversationId,
    clientMessageId,
    expiresAt,
    recipientKeyId,
    sealedBytes,
  }) {
    if (!(trustStore instanceof PeerTrustStore)) throw new Error('PeerTrustStore is required.');
    requireCanonicalUuid(conversationId, 'conversationId');
    requireCanonicalUuid(clientMessageId, 'clientMessageId');
    requireUtcTimestamp(expiresAt, 'expiresAt');
    requireCanonicalUuid(recipientKeyId, 'recipientKeyId');
    return this.#exclusive(conversationId, async () => {
      const sender = await trustStore.verifyDirectoryEntry(senderEntry, expectedSenderAddress);
      const bundle = unpackBundle(sealedBytes);
      const impl = await suitePromise;

      let session = this.#sessions.get(conversationId);
      if (bundle.kind === 'initial') {
        if (session) throw new Error('Initial Welcome received for an existing conversation.');
        const config = buildMlsConfig([
          [this.#credentialIdentity, this.#selfSignaturePublicKey()],
          [sender.credentialIdentity, sender.signaturePublicKey],
        ]);
        const welcomeMsg = decodeExactMls(bundle.welcomeBytes);
        if (welcomeMsg.wireformat !== 'mls_welcome') throw new Error('Expected MLS Welcome.');
        const joined = await joinGroup(
          welcomeMsg.welcome,
          this.#keys.publicPackage,
          this.#keys.privatePackage,
          emptyPskIndex,
          impl,
          undefined,
          undefined,
          config,
        );
        if (!bytesEqual(joined.groupContext.groupId, encoder.encode(conversationId))) {
          throw new Error('MLS group ID mismatch.');
        }
        const leaves = joined.ratchetTree.filter(node => node?.nodeType === 'leaf');
        const members = leaves.map(node => decoder.decode(node.leaf.credential.identity)).sort();
        const expectedMembers = [this.#credentialIdentity, sender.credentialIdentity].sort();
        if (members.length !== 2 || members[0] !== expectedMembers[0] || members[1] !== expectedMembers[1]) {
          throw new Error('Unexpected MLS group participants.');
        }
        session = {
          state: joined,
          peerAddress: sender.address,
          peerCredentialIdentity: sender.credentialIdentity,
          peerDeviceId: sender.deviceId,
          peerKeyId: sender.keyId,
          peerFingerprintHex: sender.fingerprintHex,
        };
      } else {
        if (!session) throw new Error('Follow-up message received for unknown conversation.');
        if (
          sender.address !== session.peerAddress ||
          sender.credentialIdentity !== session.peerCredentialIdentity ||
          sender.deviceId !== session.peerDeviceId ||
          sender.keyId !== session.peerKeyId ||
          sender.fingerprintHex !== session.peerFingerprintHex
        ) {
          throw new PeerIdentityChangedError('Sender device or key changed for existing conversation.');
        }
      }

      const expectedAad = buildAad({
        conversationId,
        clientMessageId,
        senderTenantId: sender.tenantId,
        senderUserId: sender.userId,
        senderDeviceId: sender.deviceId,
        recipientTenantId: this.#tenantId,
        recipientUserId: this.#userId,
        recipientDeviceId: this.#deviceId,
        recipientKeyId,
        expiresAt,
      });
      const appMsg = decodeExactMls(bundle.appBytes);
      if (appMsg.wireformat !== 'mls_private_message' || appMsg.privateMessage.contentType !== 'application') {
        throw new Error('Expected MLS application message.');
      }
      if (!bytesEqual(appMsg.privateMessage.authenticatedData, expectedAad)) {
        throw new Error('Authenticated envelope metadata mismatch.');
      }
      const processed = await processPrivateMessage(
        session.state,
        appMsg.privateMessage,
        makePskIndex(session.state, {}),
        impl,
      );
      if (processed.kind !== 'applicationMessage') {
        throw new Error('Unexpected MLS message kind.');
      }
      const plaintext = decoder.decode(processed.message);
      processed.consumed.forEach(zeroOutUint8Array);
      session.state = processed.newState;
      this.#sessions.set(conversationId, session);
      return plaintext;
    });
  }

  #encodePlaintext(plaintext) {
    if (typeof plaintext !== 'string' || plaintext.length === 0) {
      throw new Error('Plaintext must be a non-empty string.');
    }
    const bytes = encoder.encode(plaintext);
    if (bytes.length > MAX_PLAINTEXT_BYTES) {
      throw new Error('Plaintext exceeds maximum bound.');
    }
    return bytes;
  }

  #buildSubmitEnvelope({ clientMessageId, conversationId, peer, createdAt, expiresAt, sealedBytes }) {
    return {
      version: ENVELOPE_VERSION,
      client_message_id: clientMessageId,
      conversation_id: conversationId,
      recipient: {
        address: peer.address,
        expected_device_id: peer.deviceId,
        expected_key_id: peer.keyId,
      },
      created_at: createdAt,
      expires_at: expiresAt,
      payload: {
        content_type: CONTENT_TYPE,
        encryption_profile: CANDIDATE_PROFILE,
        ciphertext: encodeBase64Url(sealedBytes),
      },
    };
  }
}
