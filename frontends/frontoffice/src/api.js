const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const STATUSES = new Set(['AVAILABLE', 'UPCOMING', 'CLOSED', 'REVOKED', 'DOWNLOAD_LIMIT']);
const RECIPIENT_ID = /^[A-Za-z0-9_.@-]{1,128}$/;
const SHA256 = /^[0-9a-f]{64}$/;

export class ApiError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function authenticatedFetch(url, accessToken, { accept = 'application/json', headers, ...options }) {
  return fetch(url, {
    ...options,
    headers: { ...headers, Accept: accept, Authorization: 'Bearer ' + accessToken },
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
  });
}

export function createCopyApi(origin, tenant, accessToken) {
  const collection = new URL('/api/t/' + encodeURIComponent(tenant) + '/exam-copies', origin);

  async function request(url, accept, signal) {
    const response = await authenticatedFetch(url, accessToken, { accept, signal });
    if (!response.ok) {
      throw new ApiError(response.status, 'La demande a échoué.');
    }
    return response;
  }

  return {
    async list(after, signal) {
      const url = new URL(collection);
      if (after) url.searchParams.set('after', after);
      const response = await request(url, 'application/json', signal);
      const data = await response.json();

      if (!Array.isArray(data?.copies) ||
          !data.copies.every(isCopy) ||
          (data.nextCursor !== undefined && !UUID.test(data.nextCursor))) {
        throw new Error('Réponse des exemplaires invalide.');
      }
      return { copies: data.copies, nextCursor: data.nextCursor ?? null };
    },

    async download(copy, signal) {
      if (!UUID.test(copy.copyId) || copy.downloadUrl !== collection.pathname + '/' + copy.copyId + '/download') {
        throw new Error('Lien de téléchargement invalide.');
      }
      const response = await request(new URL(copy.downloadUrl, collection), 'application/pdf', signal);
      if (response.headers.get('content-type')?.split(';', 1)[0].trim() !== 'application/pdf') {
        throw new Error('Le serveur a retourné un fichier inattendu.');
      }
      const receipt = response.headers.get('X-ExamGuard-Receipt-Id');
      return { pdf: await response.blob(), receiptId: receipt && UUID.test(receipt) ? receipt : null };
    },
  };
}

export function createExamSessionApi(origin, tenant, accessToken) {
  const collection = new URL('/api/t/' + encodeURIComponent(tenant) + '/exam-sessions', origin);

  function actionUrl(sessionId, action) {
    if (!isUuid(sessionId)) throw new Error('Identifiant de session invalide.');
    return new URL(collection.pathname + '/' + sessionId + '/' + action, collection);
  }

  async function post(url, contentType, body, signal) {
    const response = await authenticatedFetch(url, accessToken, {
      method: 'POST',
      headers: { 'Content-Type': contentType },
      body,
      signal,
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const code = typeof data?.error === 'string' ? data.error : undefined;
      throw new ApiError(response.status, 'La demande a échoué.', code);
    }
    return data;
  }

  return {
    async create(details, signal) {
      const data = await post(collection, 'application/json', JSON.stringify(details), signal);
      if (!isUuid(data?.sessionId)) throw new Error('Réponse de création invalide.');
      return { sessionId: data.sessionId };
    },

    async upload(sessionId, pdf, signal) {
      const data = await post(actionUrl(sessionId, 'versions'), 'application/pdf', pdf, signal);
      if (data?.sessionId !== sessionId || !isUuid(data.versionId)
          || !Number.isSafeInteger(data.number) || data.number < 1
          || typeof data.originalSha256 !== 'string' || !SHA256.test(data.originalSha256)) {
        throw new Error('Réponse de dépôt invalide.');
      }
    },

    async publish(sessionId, recipientIds, signal) {
      const url = actionUrl(sessionId, 'publish');
      if (!Array.isArray(recipientIds) || recipientIds.length < 1 || recipientIds.length > 50) {
        throw new Error('Identifiants destinataires invalides.');
      }
      const expectedRecipients = new Set(recipientIds);
      if (expectedRecipients.size !== recipientIds.length
          || [...expectedRecipients].some(id => typeof id !== 'string' || !RECIPIENT_ID.test(id))) {
        throw new Error('Identifiants destinataires invalides.');
      }

      const data = await post(url, 'application/json', JSON.stringify({ recipientIds }), signal);
      if (data?.sessionId !== sessionId || !Array.isArray(data.copies) || data.copies.length !== expectedRecipients.size) {
        throw new Error('Réponse de publication invalide.');
      }
      const copyIds = new Set();
      const copies = data.copies.map(copy => {
        if (!isUuid(copy?.copyId) || copyIds.has(copy.copyId) || !expectedRecipients.delete(copy.recipientId)) {
          throw new Error('Réponse de publication invalide.');
        }
        copyIds.add(copy.copyId);
        return { copyId: copy.copyId, recipientId: copy.recipientId };
      });
      return { sessionId, copies };
    },
  };
}

function isUuid(value) {
  return typeof value === 'string' && UUID.test(value);
}

function isCopy(copy) {
  return copy !== null && typeof copy === 'object' &&
    typeof copy.copyId === 'string' && UUID.test(copy.copyId) &&
    typeof copy.title === 'string' && typeof copy.subject === 'string' &&
    typeof copy.downloadUrl === 'string' && STATUSES.has(copy.availability) &&
    Number.isInteger(copy.remainingDownloads) && copy.remainingDownloads >= 0 &&
    [copy.examAt, copy.opensAt, copy.closesAt].every(date => typeof date === 'string' && Number.isFinite(Date.parse(date)));
}

export function savePdf(blob, copyId) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'examguard-' + copyId + '.pdf';
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
