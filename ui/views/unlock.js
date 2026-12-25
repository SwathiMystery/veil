/* Unlock / login and recovery with the recovery key. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;
  var failures = 0;

  V.views.unlock = {
    render: function (root, params) {
      if (params && params.recover) return this.renderRecover(root);
      var pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, autofocus: true });
      var err = h('div', { class: 'error' });
      var btn = h('button', { type: 'submit', class: 'primary' }, 'Unlock');
      var form = h('form', { onSubmit: (ev) => {
        ev.preventDefault();
        err.textContent = '';
        btn.disabled = true;
        V.rawApi('POST', '/v1/auth/login', { password: pw.value }).then(() => {
          failures = 0;
          return V.loadSession();
        }).then(() => {
          var to = V.state.returnTo || '#/identities';
          V.state.returnTo = '';
          if (/^#\/(unlock|recover|setup)/.test(to)) to = '#/identities';
          V.go(to);
        }, (e) => {
          btn.disabled = false;
          pw.value = '';
          pw.focus();
          if (e.status === 429) {
            err.textContent = 'Too many attempts. Try again in ' + (e.retryAfter || 60) + ' seconds.';
            return;
          }
          if (e.status === 401 || e.status === 403 || e.status === 400) {
            failures++;
            var m = e.status === 403 ? V.errorMessage(e) : 'Wrong password.';
            if (failures >= 5) {
              var left = Math.max(10 - failures, 0);
              m += left > 0 ? ' ' + left + ' attempts left before a cooldown.' : ' A cooldown applies to further attempts.';
            }
            err.textContent = m;
            return;
          }
          err.textContent = V.errorMessage(e);
        });
      } },
        V.field('Master password', pw),
        err,
        h('div', { class: 'row between' },
          h('a', { href: '#/recover' }, 'Recover with recovery key'),
          btn));
      root.appendChild(h('div', { class: 'auth' }, V.lockup(),
        h('div', null, h('h1', null, 'Unlock your vault'), h('p', { class: 'help' }, 'Mail kept arriving while it was locked.')),
        h('div', { class: 'card' }, form)));
      setTimeout(() => { pw.focus(); }, 0);
    },

    renderRecover: function (root) {
      var key = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', class: 'mono', required: true });
      var pw = h('input', { type: 'password', autocomplete: 'new-password', required: true });
      var pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
      var err = h('div', { class: 'error' });
      var btn = h('button', { type: 'submit', class: 'primary' }, 'Recover');
      var form = h('form', { onSubmit: (ev) => {
        ev.preventDefault();
        err.textContent = '';
        if (pw.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
        if (pw.value !== pw2.value) { err.textContent = 'The two passwords do not match.'; return; }
        btn.disabled = true;
        var newPw = pw.value;
        V.rawApi('POST', '/v1/vault/recover', { recovery_key: key.value.trim(), new_password: newPw }).then((res) => {
          return V.rawApi('POST', '/v1/auth/login', { password: newPw }).catch(() => null).then(() => {
            return V.loadSession().catch(() => null);
          }).then((s) => {
            V.clear(root);
            root.appendChild(h('div', { class: 'narrow' },
              h('h1', null, 'Vault recovered'),
              h('p', null, 'The old recovery key no longer works. Save the new one below.'),
              h('p', null, 'Every session and API token (browser extension, CLI, SMTP) was revoked. Pair the extension again and create new tokens under Settings, Extension and tokens.'),
              V.recoveryScreen(res.recovery_key, s && s.instance_id, () => {
                V.go(V.state.session ? '#/identities' : '#/unlock');
              })));
          });
        }, (e) => {
          btn.disabled = false;
          err.textContent = e.status === 429 ? 'Too many recovery attempts. Try again in ' + (e.retryAfter || 3600) + ' seconds.' : V.errorMessage(e);
        });
      } },
        V.field('Recovery key', key, 'The 43 character key from your recovery kit. Spaces and hyphens are ignored.'),
        V.field('New master password', pw, V.strengthMeter(pw)),
        V.field('Repeat new master password', pw2),
        err,
        h('div', { class: 'row between' }, h('a', { href: '#/unlock' }, 'Back to unlock'), btn));
      root.appendChild(h('div', { class: 'auth' }, V.lockup(),
        h('h1', null, 'Recover the vault'),
        h('div', { class: 'card' }, form)));
    }
  };
})();
