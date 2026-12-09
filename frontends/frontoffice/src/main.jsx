import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { beginSignIn, completeSignIn, TEACHER_ROLE } from './auth.js';
import { ApiError, createCopyApi, savePdf } from './api.js';
import { TeacherPublication } from './TeacherPublication.jsx';
import './styles.css';

const tenant = import.meta.env.VITE_EXAMGUARD_TENANT || 'supcom';
const settings = { tenant, clientId: 'frontoffice-' + tenant, iamOrigin: serviceOrigin('iam') };
const apiOrigin = serviceOrigin('api');
const dateFormat = new Intl.DateTimeFormat('fr-FR', {
  day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
});
const availabilityLabels = {
  AVAILABLE: 'Disponible',
  UPCOMING: 'À venir',
  CLOSED: 'Clôturé',
  REVOKED: 'Révoqué',
  DOWNLOAD_LIMIT: 'Quota atteint',
};

function serviceOrigin(service) {
  const url = new URL(window.location.origin);
  url.hostname = service + '.' + url.hostname;
  return url.origin;
}

function App() {
  const [session, setSession] = useState(null);
  const [checking, setChecking] = useState(true);
  const [redirecting, setRedirecting] = useState(false);
  const [authMessage, setAuthMessage] = useState('');
  const endSession = useCallback((message = '') => {
    setSession(null);
    setAuthMessage(message);
  }, []);
  const expireSession = useCallback(() => {
    endSession('Votre session a expiré. Reconnectez-vous pour accéder à votre espace.');
  }, [endSession]);

  useEffect(() => {
    let mounted = true;
    completeSignIn(settings).then(
      signedIn => { if (mounted) setSession(signedIn); },
      error => { if (mounted) setAuthMessage(error.message); },
    ).finally(() => { if (mounted) setChecking(false); });
    return () => { mounted = false; };
  }, []);

  useEffect(() => {
    if (!session) return;
    const expiration = window.setTimeout(expireSession, Math.max(0, session.expiresAt - Date.now()));
    return () => window.clearTimeout(expiration);
  }, [session, expireSession]);

  async function startSignIn() {
    setRedirecting(true);
    setAuthMessage('');
    try {
      await beginSignIn(settings);
    } catch (error) {
      setAuthMessage(error.message);
      setRedirecting(false);
    }
  }

  const isTeacher = session?.role === TEACHER_ROLE;

  return <>
    <header className="site-header">
      <div className="header-inner">
        <div className="brand"><span className="brand-mark" aria-hidden="true">EG</span>ExamGuard</div>
        {session && <button type="button" className="button secondary" onClick={() => endSession()}>Se déconnecter</button>}
      </div>
    </header>
    <main>
      <div className="page-heading">
        <h1>{session ? (isTeacher ? 'Publier un examen' : 'Mes exemplaires') : 'Espace examens'}</h1>
        {session && !isTeacher && <p>Retrouvez les sujets d’examen qui vous ont été attribués.</p>}
      </div>
      {checking && <p className="panel" role="status">Vérification de la connexion…</p>}
      {!checking && !session && <section className="panel sign-in" aria-label="Connexion">
        <p>Connectez-vous avec votre compte d’enseignant ou de responsable d’examen.</p>
        {authMessage && <p className="notice error" role="alert">{authMessage}</p>}
        <button type="button" className="button primary" onClick={startSignIn} disabled={redirecting}>
          {redirecting ? 'Connexion…' : 'Se connecter'}
        </button>
      </section>}
      {session && (isTeacher
        ? <TeacherPublication origin={apiOrigin} tenant={tenant} accessToken={session.accessToken} onExpired={expireSession} />
        : <ExamCopies accessToken={session.accessToken} onExpired={expireSession} />)}
    </main>
  </>;
}

function ExamCopies({ accessToken, onExpired }) {
  const api = useMemo(() => createCopyApi(apiOrigin, tenant, accessToken), [accessToken]);
  const activeRequest = useRef(null);
  const [view, setView] = useState(null);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState('');
  const [confirmation, setConfirmation] = useState(null);

  const run = useCallback(async (action, work) => {
    if (activeRequest.current) return;
    const controller = new AbortController();
    activeRequest.current = controller;
    setBusy(action);
    setError('');
    setConfirmation(null);
    try {
      await work(controller.signal);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onExpired();
      } else {
        setError(requestError(failure, action));
      }
    } finally {
      if (activeRequest.current === controller) {
        activeRequest.current = null;
        setBusy(null);
      }
    }
  }, [onExpired]);

  const loadPage = useCallback(async (cursors, signal) => {
    const page = await api.list(cursors.at(-1), signal);
    if (!signal.aborted) setView({ ...page, cursors });
  }, [api]);

  const openPage = useCallback(cursors => run('list', signal => loadPage(cursors, signal)), [run, loadPage]);

  useEffect(() => {
    void openPage([null]);
    return () => {
      activeRequest.current?.abort();
      activeRequest.current = null;
    };
  }, [openPage]);

  function download(copy) {
    void run(copy.copyId, async signal => {
      const { pdf, receiptId } = await api.download(copy, signal);
      if (signal.aborted) return;
      savePdf(pdf, copy.copyId);
      setConfirmation({ receiptId });
      setView(current => ({ ...current, copies: current.copies.map(item => {
        if (item.copyId !== copy.copyId) return item;
        const remainingDownloads = item.remainingDownloads - 1;
        return { ...item, remainingDownloads, availability: remainingDownloads === 0 ? 'DOWNLOAD_LIMIT' : item.availability };
      }) }));
      try {
        await loadPage(view.cursors, signal);
      } catch (failure) {
        if (failure instanceof ApiError && failure.status === 401) throw failure;
        if (!signal.aborted) {
          setError('Le PDF a été téléchargé. Actualisez la liste pour vérifier votre quota.');
        }
      }
    });
  }

  return <section aria-label="Exemplaires attribués">
    <div className="list-toolbar">
      <h2>Exemplaires attribués</h2>
      <button type="button" className="button secondary" onClick={() => openPage(view?.cursors ?? [null])}
        disabled={busy !== null}>Actualiser</button>
    </div>
    {error && <p className="notice error" role="alert">{error}</p>}
    {confirmation && <div className="notice success" role="status">
      <p>Le téléchargement a été lancé.</p>
      {confirmation.receiptId && <p className="receipt">
        <strong>Reçu de téléchargement</strong>
        <code>{confirmation.receiptId}</code>
      </p>}
    </div>}
    {busy === 'list' && <p className="loading" role="status">Chargement des exemplaires…</p>}
    {view?.copies.length === 0 && <p className="panel">Aucun exemplaire publié ne vous est attribué sur cette page.</p>}
    {view && view.copies.length > 0 && <ul className="copy-list" aria-busy={busy === 'list'}>
      {view.copies.map(copy => <li key={copy.copyId}>
        <CopyCard copy={copy} busy={busy} onDownload={download} />
      </li>)}
    </ul>}
    {view && (view.cursors.length > 1 || view.nextCursor) && <nav className="pagination" aria-label="Pages des exemplaires">
      <button type="button" className="button secondary" disabled={busy !== null || view.cursors.length <= 1}
        onClick={() => openPage(view.cursors.slice(0, -1))}>Précédente</button>
      <span>Page {view.cursors.length}</span>
      <button type="button" className="button secondary" disabled={busy !== null || !view.nextCursor}
        onClick={() => openPage([...view.cursors, view.nextCursor])}>Suivante</button>
    </nav>}
  </section>;
}

function requestError(failure, action) {
  if (failure.status === 403) return 'Ce compte ne peut pas consulter ces exemplaires.';
  if (action === 'list') return 'Impossible de charger vos exemplaires. Actualisez la liste pour réessayer.';
  if (failure.status === 404) return 'Cet exemplaire est indisponible. Actualisez la liste.';
  if (failure.status === 429) return 'Le quota de téléchargement est atteint pour cet exemplaire.';
  return 'Le téléchargement a échoué. Actualisez la liste pour vérifier votre quota.';
}

function CopyCard({ copy, busy, onDownload }) {
  const available = copy.availability === 'AVAILABLE' && copy.remainingDownloads > 0;
  return <article className="panel copy-card">
    <div className="copy-heading">
      <div>
        <p className="subject">{copy.subject}</p>
        <h3>{copy.title}</h3>
      </div>
      <span className={'availability ' + copy.availability.toLowerCase()}>{availabilityLabels[copy.availability]}</span>
    </div>
    <dl className="copy-dates">
      <div><dt>Épreuve</dt><dd><ExamTime date={copy.examAt} /></dd></div>
      <div><dt>Ouverture</dt><dd><ExamTime date={copy.opensAt} /></dd></div>
      <div><dt>Clôture</dt><dd><ExamTime date={copy.closesAt} /></dd></div>
    </dl>
    <div className="copy-footer">
      <p>{copy.remainingDownloads} téléchargement{copy.remainingDownloads === 1 ? '' : 's'} restant{copy.remainingDownloads === 1 ? '' : 's'}</p>
      <button type="button" className="button primary" disabled={busy !== null || !available} onClick={() => onDownload(copy)}>
        {busy === copy.copyId ? 'Téléchargement…' : 'Télécharger le PDF'}
      </button>
    </div>
  </article>;
}

function ExamTime({ date }) {
  return <time dateTime={date}>{dateFormat.format(new Date(date))}</time>;
}

createRoot(document.getElementById('root')).render(<App />);
