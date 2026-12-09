const CALLBACK_PATH = '/callback';
const PENDING_KEY = 'examguard.frontoffice.sign-in';
const PENDING_LIFETIME_MS = 10 * 60 * 1000;
export const TEACHER_ROLE = 'ENSEIGNANT';
const OFFICER_ROLE = 'RESPONSABLE_EXAMEN';
const INVALID_CALLBACK = 'Cette tentative de connexion est invalide ou a expiré. Reconnectez-vous.';

function signInConfiguration({ iamOrigin, clientId, tenant }) {
  if (window.location.protocol !== 'https:') {
    throw new Error('La connexion à ExamGuard nécessite HTTPS.');
  }

  let iam;
  try {
    iam = new URL(iamOrigin);
  } catch {
    throw new Error('La configuration de connexion est invalide.');
  }
  if (iam.protocol !== 'https:' || iam.href !== `${iam.origin}/`
      || typeof clientId !== 'string' || clientId.trim() === ''
      || typeof tenant !== 'string' || !/^[a-z0-9][a-z0-9-]{1,31}$/.test(tenant)) {
    throw new Error('La configuration de connexion est invalide.');
  }

  return {
    iamOrigin: iam.origin,
    clientId,
    tenant,
    redirectUri: new URL(CALLBACK_PATH, window.location.origin).href,
  };
}

function base64Url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export async function beginSignIn(settings) {
  const config = signInConfiguration(settings);
  try {
    const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    const state = base64Url(crypto.getRandomValues(new Uint8Array(32)));
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
    const url = new URL('/iam/oauth/authorize', config.iamOrigin);
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: config.clientId,
      redirect_uri: config.redirectUri,
      state,
      code_challenge: base64Url(new Uint8Array(digest)),
      code_challenge_method: 'S256',
    });

    // The pending proof lives only in the tab that started this connection.
    sessionStorage.setItem(PENDING_KEY, JSON.stringify({ ...config, verifier, state, startedAt: Date.now() }));
    window.location.assign(url.href);
  } catch {
    throw new Error('Impossible de démarrer la connexion dans cet onglet. Réessayez.');
  }
}

function consumePendingSignIn() {
  try {
    const raw = sessionStorage.getItem(PENDING_KEY);
    sessionStorage.removeItem(PENDING_KEY);
    return raw === null ? null : JSON.parse(raw);
  } catch {
    throw new Error(INVALID_CALLBACK);
  }
}

function validateCallback(url, config, pending) {
  const states = url.searchParams.getAll('state');
  const now = Date.now();
  if (url.pathname !== CALLBACK_PATH || url.hash || !pending
      || !Number.isSafeInteger(pending.startedAt) || pending.startedAt > now
      || now - pending.startedAt >= PENDING_LIFETIME_MS
      || states.length !== 1 || states[0] === '' || states[0] !== pending.state
      || typeof pending.verifier !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(pending.verifier)
      || config.clientId !== pending.clientId || config.redirectUri !== pending.redirectUri
      || config.iamOrigin !== pending.iamOrigin || config.tenant !== pending.tenant) {
    throw new Error(INVALID_CALLBACK);
  }

  const codes = url.searchParams.getAll('code');
  const errors = url.searchParams.getAll('error');
  if (errors.length === 1 && errors[0] !== '' && codes.length === 0) {
    throw new Error('La connexion a été interrompue. Réessayez.');
  }
  if (errors.length !== 0 || codes.length !== 1 || codes[0] === '' || codes[0].length > 4096) {
    throw new Error(INVALID_CALLBACK);
  }
  return codes[0];
}

export async function completeSignIn(settings) {
  const url = new URL(window.location.href);
  const hasOAuthResponse = ['code', 'state', 'error'].some(name => url.searchParams.has(name));
  if (url.pathname === '/' && !hasOAuthResponse) {
    return null;
  }

  // Remove callback credentials from the current history entry before exchanging the code.
  try {
    history.replaceState(null, '', '/');
  } catch {
    throw new Error(INVALID_CALLBACK);
  }
  const pending = consumePendingSignIn();
  const config = signInConfiguration(settings);
  const code = validateCallback(url, config, pending);
  const exchangeStartedAt = Date.now();

  let token;
  try {
    const response = await fetch(new URL('/iam/oauth/token', config.iamOrigin), {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: config.clientId,
        redirect_uri: config.redirectUri,
        code,
        code_verifier: pending.verifier,
      }),
      headers: { Accept: 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
    if (!response.ok) {
      throw new Error('Échange refusé.');
    }
    token = await response.json();
  } catch {
    throw new Error('Impossible de terminer la connexion. Réessayez.');
  }

  const lifetime = token?.expires_in;
  if (typeof token?.access_token !== 'string' || !/^[A-Za-z0-9._~+/-]+=*$/.test(token.access_token)
      || typeof token.token_type !== 'string' || token.token_type.toLowerCase() !== 'bearer'
      || !Number.isSafeInteger(lifetime) || lifetime <= 0) {
    throw new Error('La réponse de connexion est invalide. Réessayez.');
  }
  const expiresAt = exchangeStartedAt + lifetime * 1000;
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) {
    throw new Error('La réponse de connexion est invalide. Réessayez.');
  }
  if (token.tenant !== config.tenant || ![TEACHER_ROLE, OFFICER_ROLE].includes(token.role)) {
    throw new Error('Cet espace est réservé aux enseignants et responsables d’examen de cet établissement.');
  }
  return { accessToken: token.access_token, expiresAt, role: token.role };
}
