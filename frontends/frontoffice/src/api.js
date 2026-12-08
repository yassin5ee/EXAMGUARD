const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const STATUSES = new Set(['AVAILABLE', 'UPCOMING', 'CLOSED', 'REVOKED', 'DOWNLOAD_LIMIT']);

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function createCopyApi(origin, tenant, accessToken) {
  const collection = new URL('/api/t/' + encodeURIComponent(tenant) + '/exam-copies', origin);

  async function request(url, accept, signal) {
    const response = await fetch(url, {
      headers: { Accept: accept, Authorization: 'Bearer ' + accessToken },
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal,
    });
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
