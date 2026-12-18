(() => {
  'use strict';
  const form = document.getElementById('unlock-form');
  const password = document.getElementById('site-password');
  const visibility = document.getElementById('toggle-password');
  const submit = document.getElementById('unlock-submit');
  const submitLabel = submit.querySelector('span');
  const error = document.getElementById('unlock-error');
  const status = document.getElementById('gate-status');
  const encoder = new TextEncoder();
  const additionalData = encoder.encode('SmartJobs encrypted website v1');
  let busy = false;

  class GateError extends Error {
    constructor(kind, message) { super(message); this.kind = kind; }
  }

  function bytesFromBase64(value) {
    if (typeof value !== 'string') throw new GateError('format', 'Die verschlüsselte Website-Datei ist unvollständig.');
    const binary = atob(value);
    return Uint8Array.from(binary, character => character.charCodeAt(0));
  }

  function setBusy(value) {
    busy = value;
    form.setAttribute('aria-busy', String(value));
    password.disabled = value;
    visibility.disabled = value;
    submit.disabled = value;
    submitLabel.textContent = value ? 'Wird geöffnet …' : 'Website öffnen';
    status.textContent = value ? 'Die Website wird in deinem Browser entschlüsselt …' : '';
  }

  visibility.addEventListener('click', () => {
    const showing = password.type === 'password';
    password.type = showing ? 'text' : 'password';
    visibility.setAttribute('aria-pressed', String(showing));
    visibility.setAttribute('aria-label', showing ? 'Passwort verbergen' : 'Passwort anzeigen');
    visibility.textContent = showing ? 'Verbergen' : 'Anzeigen';
    password.focus();
  });

  password.addEventListener('input', () => {
    password.removeAttribute('aria-invalid');
    error.textContent = '';
  });

  async function fetchEnvelope() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30000);
    try {
      const response = await fetch(new URL('payload.json', document.baseURI), {
        cache: 'no-cache', credentials: 'omit', redirect: 'error', signal: controller.signal,
      });
      if (!response.ok) throw new GateError('network', 'Die geschützte Website konnte nicht geladen werden. Bitte versuche es erneut.');
      return await response.json();
    } catch (failure) {
      if (failure instanceof GateError) throw failure;
      if (failure instanceof SyntaxError) throw new GateError('format', 'Die Website-Datei konnte nicht gelesen werden. Bitte lade die Seite neu.');
      throw new GateError('network', 'Die Website konnte nicht geladen werden. Prüfe deine Internetverbindung und versuche es erneut.');
    } finally { clearTimeout(timeout); }
  }

  async function decryptManifest(envelope, secret) {
    if (!envelope || envelope.version !== 1 || envelope.iterations !== 600000) {
      throw new GateError('format', 'Diese Website-Datei wird nicht unterstützt. Bitte lade die Seite neu.');
    }
    let salt, iv, ciphertext;
    try {
      salt = bytesFromBase64(envelope.salt);
      iv = bytesFromBase64(envelope.iv);
      ciphertext = bytesFromBase64(envelope.ciphertext);
    } catch {
      throw new GateError('format', 'Die verschlüsselte Website-Datei ist beschädigt. Bitte lade die Seite neu.');
    }
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 17) {
      throw new GateError('format', 'Die verschlüsselte Website-Datei ist unvollständig. Bitte lade die Seite neu.');
    }
    const material = await crypto.subtle.importKey('raw', encoder.encode(secret), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: envelope.iterations, hash: 'SHA-256' },
      material, { name: 'AES-GCM', length: 256 }, false, ['decrypt'],
    );
    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData, tagLength: 128 }, key, ciphertext);
    } catch {
      throw new GateError('password', 'Das Passwort stimmt nicht oder die Website-Datei wurde verändert. Bitte prüfe das Passwort und versuche es erneut.');
    }
    try {
      const manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
      if (!manifest || manifest.version !== 1 || typeof manifest.html !== 'string' || !Array.isArray(manifest.assets)) throw new Error('manifest');
      return manifest;
    } catch {
      throw new GateError('format', 'Die entschlüsselte Website ist unvollständig. Bitte lade die Seite neu.');
    } finally {
      new Uint8Array(plaintext).fill(0);
    }
  }

  function openWebsite(manifest) {
    const assetUrls = [];
    const revokeAssets = () => { for (const url of assetUrls) URL.revokeObjectURL(url); assetUrls.length = 0; };
    try {
      let html = manifest.html;
      const placeholders = new Set();
      for (const asset of manifest.assets) {
        if (!asset || !/^__SJ_ASSET_\d+__$/.test(asset.placeholder) || placeholders.has(asset.placeholder)
          || typeof asset.mime !== 'string' || !/^[\w.+-]+\/[\w.+-]+(?:;[^\r\n]*)?$/.test(asset.mime)) {
          throw new Error('asset');
        }
        placeholders.add(asset.placeholder);
        const url = URL.createObjectURL(new Blob([bytesFromBase64(asset.data)], { type: asset.mime }));
        assetUrls.push(url);
        html = html.split(asset.placeholder).join(url);
      }
      if (/__SJ_ASSET_\d+__/.test(html)) throw new Error('missing asset');
      password.value = '';
      // Nach dem Entsperren immer oben auf der Startseite beginnen.
      history.scrollRestoration = 'manual';
      history.replaceState(null, '', location.pathname + location.search);
      document.open();
      document.write(html);
      document.close();
      const style = document.createElement('style');
      style.textContent = '.sj-password-lock{position:fixed;right:16px;bottom:16px;z-index:2147483000;display:inline-flex;align-items:center;gap:7px;min-height:44px;padding:8px 14px;border:1px solid #7d93a8;border-radius:4px;background:#fff;color:#0a2440;box-shadow:0 4px 16px #0a244026;font:700 15px/1.4 "Helvetica Neue",Helvetica,Arial,sans-serif;cursor:pointer}.sj-password-lock:hover{background:#e8f0fa}.sj-password-lock:focus-visible{outline:3px solid #1260c0;outline-offset:3px}.sj-password-lock svg{width:16px;height:16px}@media print{.sj-password-lock{display:none}}';
      document.head.append(style);
      const lock = document.createElement('button');
      lock.id = 'lock-site';
      lock.type = 'button';
      lock.className = 'sj-password-lock';
      lock.setAttribute('aria-label', 'Website sperren');
      lock.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V6a4 4 0 0 1 8 0v4"/></svg><span>Sperren</span>';
      lock.addEventListener('click', () => {
        revokeAssets();
        document.documentElement.replaceChildren();
        window.location.reload();
      });
      document.body.append(lock);
      window.addEventListener('pagehide', revokeAssets, { once: true });
    } catch {
      revokeAssets();
      throw new GateError('format', 'Die Website konnte nicht vollständig geöffnet werden. Bitte lade die Seite neu.');
    }
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (busy || !form.reportValidity()) return;
    if (!window.isSecureContext || !window.crypto?.subtle) {
      error.textContent = 'Dein Browser unterstützt die Entschlüsselung hier nicht. Bitte öffne die HTTPS-Adresse in einem aktuellen Browser.';
      return;
    }
    error.textContent = '';
    password.removeAttribute('aria-invalid');
    let secret = password.value;
    let opened = false;
    setBusy(true);
    try {
      const envelope = await fetchEnvelope();
      const manifest = await decryptManifest(envelope, secret);
      secret = '';
      openWebsite(manifest);
      opened = true;
    } catch (failure) {
      error.textContent = failure instanceof GateError ? failure.message : 'Die Website konnte nicht geöffnet werden. Bitte lade die Seite neu und versuche es erneut.';
      if (failure instanceof GateError && failure.kind === 'password') password.setAttribute('aria-invalid', 'true');
    } finally {
      secret = '';
      if (!opened && form.isConnected) {
        setBusy(false);
        if (password.getAttribute('aria-invalid') === 'true') { password.focus(); password.select(); }
      }
    }
  });
})();
