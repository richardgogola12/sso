// Prihlásenie a registrácia odtlačkom (WebAuthn / passkey).
(() => {
  const base = document.querySelector('meta[name=base]').content;
  const csrf = document.querySelector('meta[name=csrf]').content;

  const b64uToBuf = (s) => {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
  };
  const bufToB64u = (b) =>
    btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  async function api(action, body = {}) {
    const r = await fetch(base + 'api/webauthn.php?action=' + action, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({ error: 'Neplatná odpoveď servera' }));
    if (!r.ok || j.error) throw new Error(j.error || 'Chyba ' + r.status);
    return j;
  }

  function friendly(e) {
    if (e && e.name === 'NotAllowedError') return 'Overenie bolo zrušené alebo vypršalo.';
    if (e && e.name === 'InvalidStateError') return 'Toto zariadenie už je zaregistrované.';
    if (e && e.name === 'SecurityError') return 'Prehliadač odmietol doménu (sedí rp_id v config.php?).';
    return (e && e.message) || String(e);
  }

  window.ssoSupported = () => !!(window.PublicKeyCredential && navigator.credentials);

  window.ssoPasskeyLogin = async (continueUrl) => {
    const o = await api('login_options');
    o.challenge = b64uToBuf(o.challenge);
    if (o.allowCredentials) o.allowCredentials.forEach((c) => (c.id = b64uToBuf(c.id)));
    let cred;
    try {
      cred = await navigator.credentials.get({ publicKey: o });
    } catch (e) {
      throw new Error(friendly(e));
    }
    const res = await api('login_verify', {
      id: bufToB64u(cred.rawId),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
      continue: continueUrl || '',
    });
    location.href = res.redirect;
  };

  window.ssoPasskeyRegister = async (name) => {
    const o = await api('register_options');
    o.challenge = b64uToBuf(o.challenge);
    o.user.id = b64uToBuf(o.user.id);
    (o.excludeCredentials || []).forEach((c) => (c.id = b64uToBuf(c.id)));
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: o });
    } catch (e) {
      throw new Error(friendly(e));
    }
    return api('register_verify', {
      name: name || '',
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      attestationObject: bufToB64u(cred.response.attestationObject),
    });
  };

  // Tlačidlá s data-atribútmi
  document.addEventListener('click', async (ev) => {
    const btn = ev.target.closest('[data-passkey-login],[data-passkey-register]');
    if (!btn) return;
    ev.preventDefault();
    const out = document.getElementById(btn.dataset.out || 'passkey-msg');
    const show = (m, t) => { if (out) { out.className = 'small mt-2 text-' + t; out.textContent = m; } };
    if (!window.ssoSupported()) return show('Tento prehliadač nepodporuje prihlásenie odtlačkom.', 'danger');
    btn.disabled = true;
    try {
      if (btn.hasAttribute('data-passkey-login')) {
        show('Over sa odtlačkom…', 'secondary');
        await window.ssoPasskeyLogin(btn.dataset.continue);
      } else {
        const nameInput = document.getElementById('passkey-name');
        show('Over sa odtlačkom…', 'secondary');
        await window.ssoPasskeyRegister(nameInput ? nameInput.value : '');
        location.reload();
      }
    } catch (e) {
      show(e.message, 'danger');
      btn.disabled = false;
    }
  });
})();
