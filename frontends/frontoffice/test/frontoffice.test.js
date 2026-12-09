import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { createCopyApi } from '../src/api.js';
import { beginSignIn, completeSignIn } from '../src/auth.js';

const origin = 'https://examguard.local';
const settings = { iamOrigin: 'https://iam.examguard.local', clientId: 'frontoffice-supcom', tenant: 'supcom' };

function useSignInTab(t) {
  const saved = new Map();
  const location = new URL('/', origin);
  const redirects = [];
  const globals = {
    window: { location: Object.assign(location, { assign: url => redirects.push(new URL(url)) }) },
    sessionStorage: {
      setItem: (key, value) => saved.set(key, value),
      getItem: key => saved.get(key) ?? null,
      removeItem: key => saved.delete(key),
    },
    history: { replaceState: (_, __, path) => { location.href = new URL(path, origin).href; } },
  };
  for (const [name, value] of Object.entries(globals)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => previous ? Object.defineProperty(globalThis, name, previous) : delete globalThis[name]);
  }
  return { saved, location, redirects };
}

test('exchanges the callback once with the original verifier and clears browser credentials', async t => {
  const { saved, location, redirects } = useSignInTab(t);
  await beginSignIn(settings);
  const pending = JSON.parse([...saved.values()][0]);
  assert.equal(redirects[0].searchParams.get('code_challenge_method'), 'S256');
  assert.equal(redirects[0].searchParams.get('code_challenge'), createHash('sha256').update(pending.verifier).digest('base64url'));
  assert.notEqual(pending.state, pending.verifier);

  location.href = origin + '/callback?state=' + pending.state + '&code=fixture-code';
  const exchange = t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(location.href, origin + '/');
    assert.equal(saved.size, 0);
    assert.equal(url.href, settings.iamOrigin + '/iam/oauth/token');
    assert.equal(options.body.get('code_verifier'), pending.verifier);
    assert.equal(options.body.get('redirect_uri'), origin + '/callback');
    return Response.json({ access_token: 'fixture-token', token_type: 'Bearer', expires_in: 60,
      role: 'RESPONSABLE_EXAMEN', tenant: 'supcom' });
  });
  const session = await completeSignIn(settings);
  assert.equal(session.accessToken, 'fixture-token');
  assert.equal(session.role, 'RESPONSABLE_EXAMEN');
  assert.ok(session.expiresAt > Date.now());
  assert.equal(await completeSignIn(settings), null);
  assert.equal(exchange.mock.callCount(), 1);
  assert.equal(saved.size, 0);
});

test('signs teachers in and rejects other roles or institutions', async t => {
  const { location, redirects } = useSignInTab(t);
  let account = { role: 'ENSEIGNANT', tenant: 'supcom' };
  t.mock.method(globalThis, 'fetch', async () => Response.json({
    access_token: 'fixture-token', token_type: 'Bearer', expires_in: 60, ...account,
  }));

  async function signIn() {
    await beginSignIn(settings);
    location.href = origin + '/callback?code=fixture-code&state=' + redirects.at(-1).searchParams.get('state');
    return completeSignIn(settings);
  }

  assert.equal((await signIn()).role, 'ENSEIGNANT');
  account = { role: 'AUDITEUR', tenant: 'supcom' };
  await assert.rejects(signIn(), /réservé aux enseignants et responsables/);
  account = { role: 'ENSEIGNANT', tenant: 'enit' };
  await assert.rejects(signIn(), /réservé aux enseignants et responsables/);
});

test('rejects an OAuth callback with mismatched state before contacting IAM', async t => {
  const { saved, location } = useSignInTab(t);
  await beginSignIn(settings);
  location.href = origin + '/callback?state=wrong-state&code=fixture-code';
  const exchange = t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected exchange'); });
  await assert.rejects(completeSignIn(settings), /tentative de connexion/);
  assert.equal(location.href, origin + '/');
  assert.equal(saved.size, 0);
  assert.equal(exchange.mock.callCount(), 0);
});

test('only downloads the authenticated copy from its expected API origin and path', async t => {
  const api = createCopyApi('https://api.examguard.local', 'supcom', 'fixture-token');
  const copyId = '34083efa-d78c-4458-9df7-33ca406ee8b2';
  const receiptId = 'f8dc63c4-5961-4140-aa7f-08f53cec62f1';
  const path = '/api/t/supcom/exam-copies/' + copyId + '/download';
  const request = t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url.href, 'https://api.examguard.local' + path);
    assert.equal(options.headers.Authorization, 'Bearer fixture-token');
    assert.equal(options.redirect, 'error');
    return new Response('%PDF-fixture', {
      headers: { 'Content-Type': 'application/pdf', 'X-ExamGuard-Receipt-Id': receiptId },
    });
  });
  await assert.rejects(api.download({ copyId, downloadUrl: '//unexpected.test' + path }), /Lien de téléchargement invalide/);
  assert.equal(request.mock.callCount(), 0);
  const downloaded = await api.download({ copyId, downloadUrl: path });
  assert.equal(downloaded.receiptId, receiptId);
  assert.equal(await downloaded.pdf.text(), '%PDF-fixture');
  assert.equal(request.mock.callCount(), 1);
});

test('keeps a successful PDF download when its receipt header is unavailable', async t => {
  const api = createCopyApi('https://api.examguard.local', 'supcom', 'fixture-token');
  const copyId = '34083efa-d78c-4458-9df7-33ca406ee8b2';
  const path = '/api/t/supcom/exam-copies/' + copyId + '/download';
  t.mock.method(globalThis, 'fetch', async () => new Response('%PDF-fixture', {
    headers: { 'Content-Type': 'application/pdf' },
  }));
  const { pdf, receiptId } = await api.download({ copyId, downloadUrl: path });
  assert.equal(receiptId, null);
  assert.equal(await pdf.text(), '%PDF-fixture');
});
