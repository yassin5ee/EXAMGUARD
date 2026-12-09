import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, createExamSessionApi } from './api.js';

const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const MAX_PDF_BYTES = 20 * 1024 * 1024;
const progress = {
  create: 'Création de la session…',
  upload: 'Dépôt du sujet…',
  publish: 'Génération et publication des exemplaires…',
};
const apiMessages = {
  INVALID_WINDOW: 'La clôture doit être postérieure à l’ouverture des téléchargements.',
  WINDOW_CLOSED: 'La fenêtre de téléchargement est clôturée. Créez une session avec de nouvelles dates.',
  INVALID_RECIPIENTS: 'Vérifiez que chaque identifiant correspond à un responsable d’examen actif de votre établissement.',
  INVALID_PDF: 'Choisissez un PDF non chiffré de 1 à 50 pages.',
  PDF_TOO_LARGE: 'Le PDF ne doit pas dépasser 20 Mio.',
  PDF_NOT_MARKABLE: 'Ce PDF ne peut pas être marqué. Choisissez une autre version du sujet.',
  SOURCE_REQUIRED: 'Déposez de nouveau le sujet avant de publier.',
  SESSION_PUBLISHED: 'Cette session a déjà été publiée ou révoquée.',
  SEAL_UNAVAILABLE: 'La création du sceau est indisponible. Contactez l’administrateur ExamGuard.',
};
const publicationRejections = new Set([
  'INVALID_RECIPIENTS', 'WINDOW_CLOSED', 'PDF_NOT_MARKABLE', 'SOURCE_REQUIRED', 'SEAL_UNAVAILABLE',
]);

export function TeacherPublication({ origin, tenant, accessToken, onExpired }) {
  const api = useMemo(() => createExamSessionApi(origin, tenant, accessToken), [origin, tenant, accessToken]);
  const active = useRef(null);
  const form = useRef(null);
  const success = useRef(null);
  const [sessionId, setSessionId] = useState(null);
  const [uploaded, setUploaded] = useState(false);
  const [recipientsLocked, setRecipientsLocked] = useState(false);
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  useEffect(() => () => active.current?.abort(), []);
  useEffect(() => { if (result) success.current?.focus(); }, [result]);

  function reset() {
    form.current?.reset();
    setSessionId(null);
    setUploaded(false);
    setRecipientsLocked(false);
    setError('');
    setResult(null);
  }

  async function submit(event) {
    event.preventDefault();
    if (active.current) return;

    let input;
    try {
      input = readPublication(new FormData(event.currentTarget), { sessionId, uploaded });
    } catch (failure) {
      setError(failure.message);
      return;
    }

    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setError('');
    let id = sessionId;
    let action;
    try {
      if (!id) {
        action = 'create';
        setBusy(action);
        ({ sessionId: id } = await api.create(input.details, signal));
        if (signal.aborted) return;
        setSessionId(id);
      }
      if (!uploaded) {
        action = 'upload';
        setBusy(action);
        await api.upload(id, input.pdf, signal);
        if (signal.aborted) return;
        setUploaded(true);
      }
      action = 'publish';
      setBusy(action);
      const publication = await api.publish(id, input.recipientIds, signal);
      if (!signal.aborted) setResult(publication);
    } catch (failure) {
      if (signal.aborted) return;
      const apiError = failure instanceof ApiError ? failure : null;
      if (apiError?.status === 401) {
        onExpired();
        return;
      }
      const rejected = action === 'publish' && publicationRejections.has(apiError?.code);
      const uncertain = action === 'publish' &&
        (!apiError || apiError.status >= 500 || apiError.status === 408) && !rejected;
      if (uncertain) setRecipientsLocked(true);
      if (rejected) setRecipientsLocked(false);
      if (apiError?.code === 'PDF_NOT_MARKABLE' || apiError?.code === 'SOURCE_REQUIRED') setUploaded(false);
      setError(uncertain
        ? 'Impossible de confirmer la publication.'
        : publicationError(failure, action));
    } finally {
      active.current = null;
      if (!signal.aborted) setBusy(null);
    }
  }

  if (result) {
    return <section className="panel publication-result" aria-labelledby="publication-result">
      <div className="notice success">
        <h2 id="publication-result" ref={success} tabIndex={-1}>Examen publié</h2>
        <p role="status">{result.copies.length} {result.copies.length === 1 ? 'exemplaire a été attribué.' : 'exemplaires ont été attribués.'}</p>
      </div>
      <p>Session <code>{result.sessionId}</code></p>
      <ul className="publication-copies" aria-label="Exemplaires attribués">
        {result.copies.map(copy => <li key={copy.copyId}>
          <strong>{copy.recipientId}</strong><code>{copy.copyId}</code>
        </li>)}
      </ul>
      <button type="button" className="button secondary" onClick={reset}>Nouvel examen</button>
    </section>;
  }

  return <form className="panel publication-form" ref={form} onSubmit={submit} aria-label="Publication d’un examen">
    <fieldset disabled={busy !== null}>
      <legend>Détails de l’examen</legend>
      <div className="publication-fields">
        <label>Intitulé<input name="title" required maxLength={200} readOnly={Boolean(sessionId)} /></label>
        <label>Matière<input name="subject" required maxLength={120} readOnly={Boolean(sessionId)} /></label>
      </div>
      <div className="publication-fields publication-dates" aria-describedby="publication-time-zone">
        <label>Date et heure de l’épreuve
          <input type="datetime-local" name="examAt" required readOnly={Boolean(sessionId)} />
        </label>
        <label>Ouverture des téléchargements
          <input type="datetime-local" name="opensAt" required readOnly={Boolean(sessionId)} />
        </label>
        <label>Clôture des téléchargements
          <input type="datetime-local" name="closesAt" required readOnly={Boolean(sessionId)} />
        </label>
      </div>
      <p className="field-help" id="publication-time-zone">Fuseau horaire du navigateur ({timeZone}).</p>
    </fieldset>
    <fieldset disabled={busy !== null}>
      <legend>Distribution</legend>
      <label>Sujet PDF
        <input type="file" name="pdf" accept="application/pdf,.pdf" required={!uploaded} disabled={uploaded}
          aria-describedby="publication-pdf-help" />
      </label>
      <p className="field-help" id="publication-pdf-help">
        {uploaded ? 'Le sujet a été déposé.' : 'PDF non chiffré, de 1 à 50 pages et de 20 Mio maximum.'}
      </p>
      <label>Identifiants des responsables
        <textarea name="recipients" rows={3} required maxLength={6500} readOnly={recipientsLocked}
          aria-describedby="publication-recipient-help" />
      </label>
      <p className="field-help" id="publication-recipient-help">
        {recipientsLocked ? 'Réessayez avec la même liste pour confirmer la publication.'
          : 'Séparez les identifiants par des virgules ou des retours à la ligne. Maximum 50.'}
      </p>
    </fieldset>
    {error && <p className="notice error" role="alert">{error}</p>}
    {busy && <p className="loading" role="status">{progress[busy]}</p>}
    <div className="publication-actions">
      <button type="submit" className="button primary" disabled={busy !== null}>Publier</button>
      {sessionId && !recipientsLocked && <button type="button" className="button secondary"
        disabled={busy !== null} onClick={reset}>Recommencer</button>}
    </div>
  </form>;
}

function readPublication(form, { sessionId, uploaded }) {
  const recipientIds = form.get('recipients').split(/[,\r\n]+/).map(id => id.trim()).filter(Boolean);
  if (recipientIds.length < 1 || recipientIds.length > 50 || new Set(recipientIds).size !== recipientIds.length ||
      recipientIds.some(id => !/^[A-Za-z0-9_.@-]{1,128}$/.test(id))) {
    throw new Error('Saisissez de 1 à 50 identifiants valides et distincts.');
  }

  const pdf = form.get('pdf');
  if (!uploaded && (!(pdf instanceof File) || pdf.size === 0 || pdf.size > MAX_PDF_BYTES)) {
    throw new Error('Choisissez un PDF de 20 Mio maximum.');
  }

  let details;
  if (!sessionId) {
    const title = form.get('title').trim();
    const subject = form.get('subject').trim();
    if (!title || !subject) throw new Error('Renseignez l’intitulé et la matière.');
    const examAt = new Date(form.get('examAt') || NaN);
    const opensAt = new Date(form.get('opensAt') || NaN);
    const closesAt = new Date(form.get('closesAt') || NaN);
    if (![examAt, opensAt, closesAt].every(date => Number.isFinite(date.getTime()))) {
      throw new Error('Renseignez les trois dates et heures de l’examen.');
    }
    if (opensAt >= closesAt) throw new Error(apiMessages.INVALID_WINDOW);
    if (closesAt.getTime() <= Date.now()) throw new Error('Choisissez une date de clôture à venir.');
    details = { title, subject, examAt: examAt.toISOString(), opensAt: opensAt.toISOString(), closesAt: closesAt.toISOString() };
  }
  return { details, pdf, recipientIds };
}

function publicationError(failure, action) {
  if (failure instanceof ApiError) {
    if (Object.hasOwn(apiMessages, failure.code)) return apiMessages[failure.code];
    if (failure.status === 403) return 'Ce compte ne peut pas publier d’examens.';
    if (failure.status === 404) return 'La session ou le service de distribution est introuvable.';
    if (failure.status === 413 && action === 'upload') return apiMessages.PDF_TOO_LARGE;
  }
  if (action === 'create') return 'Impossible de créer la session. Vérifiez les détails de l’examen puis réessayez.';
  if (action === 'upload') return 'Impossible de déposer le sujet. Vérifiez le PDF puis réessayez.';
  return 'Impossible de publier les exemplaires. Réessayez.';
}
