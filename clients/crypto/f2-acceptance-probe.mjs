// Local stdin/stdout JSON-line probe used by tests/Harness/F2ExitGateAcceptanceTests.cs
// to exercise the candidate ts-mls 1.6.4 adapter against real Gateway HTTPS and PostgreSQL 18.
// Never connects to databases or networks and never outputs private keys.
import readline from 'node:readline';
import {
  MlsCandidateClient,
  PeerTrustStore,
  decodeBase64Url,
} from './mls-adapter.mjs';

const clients = new Map();
const trustStores = new Map();

function getClient(name) {
  const client = clients.get(name);
  if (!client) throw new Error(`Unknown client ${name}.`);
  return client;
}

function getTrustStore(name) {
  let store = trustStores.get(name);
  if (!store) {
    store = new PeerTrustStore();
    trustStores.set(name, store);
  }
  return store;
}

async function handle(command) {
  switch (command.op) {
    case 'create': {
      const client = await MlsCandidateClient.create({
        tenantId: command.tenantId,
        userId: command.userId,
        postmanId: command.postmanId,
        deviceId: command.deviceId,
        address: command.address,
      });
      clients.set(command.name, client);
      getTrustStore(command.name);
      return {
        ok: true,
        public_key_package: client.publicKeyPackageBase64Url,
        fingerprint_hex: client.fingerprintHex,
      };
    }
    case 'trust': {
      getTrustStore(command.name).trustOutOfBand(command.address, command.fingerprintHex);
      return { ok: true };
    }
    case 'seal_first': {
      const envelope = await getClient(command.name).sealFirstMessage({
        expectedRecipientAddress: command.expectedRecipientAddress,
        recipientEntry: command.recipientEntry,
        trustStore: getTrustStore(command.name),
        conversationId: command.conversationId,
        clientMessageId: command.clientMessageId,
        plaintext: command.plaintext,
        createdAt: command.createdAt,
        expiresAt: command.expiresAt,
      });
      return { ok: true, envelope };
    }
    case 'seal_followup': {
      const envelope = await getClient(command.name).sealFollowUpMessage({
        expectedRecipientAddress: command.expectedRecipientAddress,
        recipientEntry: command.recipientEntry,
        trustStore: getTrustStore(command.name),
        conversationId: command.conversationId,
        clientMessageId: command.clientMessageId,
        plaintext: command.plaintext,
        createdAt: command.createdAt,
        expiresAt: command.expiresAt,
      });
      return { ok: true, envelope };
    }
    case 'open': {
      const plaintext = await getClient(command.name).openSealedBundle({
        expectedSenderAddress: command.expectedSenderAddress,
        senderEntry: command.senderEntry,
        trustStore: getTrustStore(command.name),
        conversationId: command.conversationId,
        clientMessageId: command.clientMessageId,
        expiresAt: command.expiresAt,
        recipientKeyId: command.recipientKeyId,
        sealedBytes: decodeBase64Url(command.sealedBase64Url),
      });
      return { ok: true, plaintext };
    }
    default:
      throw new Error(`Unsupported operation ${command.op}.`);
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  try {
    const response = await handle(JSON.parse(line));
    process.stdout.write(`${JSON.stringify(response)}\n`);
  } catch (error) {
    process.stdout.write(`${JSON.stringify({ ok: false, error_name: error?.name || 'Error' })}\n`);
  }
}
