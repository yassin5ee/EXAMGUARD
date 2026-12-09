import assert from 'node:assert/strict';
import test from 'node:test';
import { ApiError, createExamSessionApi } from '../src/api.js';

const origin = 'https://api.examguard.local';
const collection = origin + '/api/t/supcom/exam-sessions';
const sessionId = 'a3512bfa-fc4e-4f63-8403-4c6c43046c7a';
const otherSessionId = '15727acb-81cf-4104-8a30-0dddaa59d43a';
const versionId = '7ee25806-06fa-4ac0-bd76-9a664db90430';
const details = {
  title: 'Épreuve de réseaux', subject: 'Réseaux', examAt: '2027-01-15T10:00:00Z',
  opensAt: '2027-01-14T10:00:00Z', closesAt: '2027-01-15T10:00:00Z',
};
const pdf = new File(['%PDF-fixture'], 'sujet.pdf', { type: 'application/pdf' });
const version = { sessionId, versionId, number: 1, originalSha256: 'a'.repeat(64) };
const amal = { copyId: 'a27e18e4-1bb4-45f2-9686-2916c2232b24', recipientId: 'amal' };
const sami = { copyId: '34a89f4c-3dbf-427b-b40e-052d2fa61624', recipientId: 'sami' };

test('creates, uploads and publishes through the tenant API with the expected request bodies', async t => {
  const api = createExamSessionApi(origin, 'supcom', 'fixture-token');
  const signal = new AbortController().signal;
  const expected = [
    [collection, 'application/json', JSON.stringify(details), Response.json({ sessionId }, { status: 201 })],
    [collection + '/' + sessionId + '/versions', 'application/pdf', pdf, Response.json(version, { status: 201 })],
    [collection + '/' + sessionId + '/publish', 'application/json', JSON.stringify({ recipientIds: ['amal', 'sami'] }),
      Response.json({ sessionId, copies: [sami, { ...amal, downloadUrl: 'https://unexpected.test/' }] })],
  ];
  const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
    const [href, contentType, body, response] = expected.shift();
    assert.equal(url.href, href);
    assert.equal(options.method, 'POST');
    assert.equal(options.headers['Content-Type'], contentType);
    assert.equal(options.headers.Accept, 'application/json');
    assert.equal(options.headers.Authorization, 'Bearer fixture-token');
    assert.equal(options.body, body);
    assert.equal(options.credentials, 'omit');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.redirect, 'error');
    assert.equal(options.signal, signal);
    return response;
  });

  assert.deepEqual(await api.create(details, signal), { sessionId });
  await api.upload(sessionId, pdf, signal);
  assert.deepEqual(await api.publish(sessionId, ['amal', 'sami'], signal), { sessionId, copies: [sami, amal] });
  assert.equal(fetch.mock.callCount(), 3);
});

test('rejects invalid session paths and duplicate recipients before making requests', async t => {
  const api = createExamSessionApi(origin, 'supcom', 'fixture-token');
  const fetch = t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected request'); });

  await assert.rejects(api.upload('../other-session', pdf), /Identifiant de session invalide/);
  await assert.rejects(api.publish('https://unexpected.test/', ['amal']), /Identifiant de session invalide/);
  await assert.rejects(api.publish(sessionId, ['amal', 'amal']), /Identifiants destinataires invalides/);
  assert.equal(fetch.mock.callCount(), 0);
});

test('rejects malformed identifiers and a version returned for another session', async t => {
  const api = createExamSessionApi(origin, 'supcom', 'fixture-token');
  const responses = [
    { sessionId: [sessionId] },
    { ...version, sessionId: otherSessionId },
    { ...version, versionId: 'bad-version-id' },
  ];
  t.mock.method(globalThis, 'fetch', async () => Response.json(responses.shift(), { status: 201 }));

  await assert.rejects(api.create(details), /Réponse de création invalide/);
  await assert.rejects(api.upload(sessionId, pdf), /Réponse de dépôt invalide/);
  await assert.rejects(api.upload(sessionId, pdf), /Réponse de dépôt invalide/);
});

test('requires one distinct copy per requested recipient in the expected session', async t => {
  const api = createExamSessionApi(origin, 'supcom', 'fixture-token');
  const responses = [
    { sessionId: otherSessionId, copies: [amal, sami] },
    { sessionId, copies: [amal] },
    { sessionId, copies: [amal, { ...sami, recipientId: 'unexpected' }] },
    { sessionId, copies: [amal, { ...sami, recipientId: amal.recipientId }] },
    { sessionId, copies: [amal, { ...sami, copyId: amal.copyId }] },
    { sessionId, copies: [amal, { ...sami, copyId: ['not-a-copy-id'] }] },
  ];
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(responses.shift()));
  const count = responses.length;
  for (let index = 0; index < count; index++) {
    await assert.rejects(api.publish(sessionId, ['amal', 'sami']), /Réponse de publication invalide/);
  }
  assert.equal(fetch.mock.callCount(), count);
});

test('preserves the HTTP status and structured error code without exposing a response message', async t => {
  const api = createExamSessionApi(origin, 'supcom', 'fixture-token');
  const responses = [
    Response.json({ error: 'INVALID_RECIPIENTS', message: 'Unexpected response detail' }, { status: 400 }),
    new Response('Unexpected response detail', { status: 401 }),
  ];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());

  await assert.rejects(api.publish(sessionId, ['amal']), error =>
    error instanceof ApiError && error.status === 400 && error.code === 'INVALID_RECIPIENTS'
    && error.message === 'La demande a échoué.');
  await assert.rejects(api.create(details), error =>
    error instanceof ApiError && error.status === 401 && error.code === undefined);
});
