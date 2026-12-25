/* Setup (first run): master password with strength meter, Argon2 memory
   slider with a measured estimate, setup token when not on loopback, then the
   recovery key screen with download, copy and a type-back check. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  function groups(key) {
    var sizes = [8, 8, 8, 8, 8, 3], out = [], i = 0;
    sizes.forEach((n) => { out.push(key.slice(i, i + n)); i += n; });
    if (i < key.length) out[out.length - 1] += key.slice(i);
    return out;
  }

  // recoveryScreen renders the shared "your recovery key" card. onContinue is
  // called when the three type-back groups match.
  V.recoveryScreen = (key, instanceId, onContinue) => {
    var card = V.tpl('tpl-recovery');
    var gs = groups(key);
    card.slotEl('key').textContent = gs.join(' ');
    card.slotEl('copy').addEventListener('click', () => { V.copy(gs.join('-'), 'Recovery key'); });
    card.slotEl('download').addEventListener('click', () => {
      var text = 'veil recovery kit\n\nInstance: ' + (instanceId || 'unknown') + '\nDate: ' + new Date().toISOString() +
        '\nRecovery key: ' + gs.join('-') + '\n\nThis key together with a new password restores access to the vault. Keep it offline.\n';
      V.downloadText('veil-recovery-kit.txt', text);
    });
    var picks = [];
    while (picks.length < 3) {
      var n = Math.floor(Math.random() * 5); // groups 1 to 5 (the 8-char ones)
      if (picks.indexOf(n) < 0) picks.push(n);
    }
    picks.sort();
    var inputs = [];
    var checks = card.slotEl('checks');
    picks.forEach((n) => {
      var inp = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', class: 'mono' });
      inputs.push(inp);
      checks.appendChild(V.field('Group ' + (n + 1), inp));
      inp.addEventListener('input', validate);
    });
    var cont = card.slotEl('continue');
    function validate() {
      var ok = true;
      inputs.forEach((inp, i) => {
        var want = gs[picks[i]];
        var got = inp.value.replace(/[\s\-]/g, '');
        if (got !== want) ok = false;
      });
      cont.disabled = !ok;
      card.slotEl('error').textContent = '';
    }
    cont.addEventListener('click', onContinue);
    return card;
  };

  V.views.setup = {
    render: function (root) {
      var self = this;
      var info = V.state.setup || { initialized: false, needs_token: true };
      if (info.initialized) { V.go('#/unlock'); return; }
      var pw = h('input', { type: 'password', autocomplete: 'new-password', required: true });
      var pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
      var meter = V.strengthMeter(pw);
      var mem = h('input', { type: 'range', min: '19', max: '256', step: '1', value: '64' });
      var memLabel = h('span', null, '64 MiB');
      var est = h('span', { class: 'help' }, '');
      mem.addEventListener('input', () => { memLabel.textContent = mem.value + ' MiB'; est.textContent = ''; });
      var measure = B({ class: 'small', onClick: () => {
        measure.disabled = true; est.textContent = 'Measuring';
        V.rawApi('POST', '/v1/setup?benchmark=1', { kdf: { mem_kib: parseInt(mem.value, 10) * 1024, time: 3 } }).then((r) => {
          var ms = r && (r.ms || r.duration_ms || r.millis);
          est.textContent = ms ? 'One unlock takes about ' + (ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : ms + ' ms') + ' on this server.' : 'Measured.';
        }, (e) => { est.textContent = 'Could not measure: ' + V.errorMessage(e); }).then(() => { measure.disabled = false; });
      } }, 'Measure');
      var token = h('input', { type: 'text', autocomplete: 'off', class: 'mono' });
      var err = h('div', { class: 'error' });
      var submit = h('button', { type: 'submit', class: 'primary' }, 'Create vault');
      var form = h('form', { onSubmit: (ev) => {
        ev.preventDefault();
        err.textContent = '';
        if (pw.value.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
        if (pw.value !== pw2.value) { err.textContent = 'The two passwords do not match.'; return; }
        if (V.passwordStrength(pw.value).score < 2) { err.textContent = 'That password is too weak for a vault master password.'; return; }
        var body = { password: pw.value, kdf: { mem_kib: parseInt(mem.value, 10) * 1024, time: 3 } };
        if (info.needs_token) body.setup_token = token.value.trim();
        submit.disabled = true;
        V.rawApi('POST', '/v1/setup', body).then((res) => {
          V.state.setup = { initialized: true, needs_token: false };
          // Log in right away so the kit can carry the instance id and the
          // user lands in the app after confirming the key.
          return V.rawApi('POST', '/v1/auth/login', { password: pw.value }).catch(() => null).then(() => {
            return V.loadSession().catch(() => null);
          }).then((s) => {
            self.showRecovery(root, res.recovery_key, s && s.instance_id);
          });
        }, (e) => {
          submit.disabled = false;
          err.textContent = V.errorMessage(e);
        });
      } },
        V.field('Master password', pw, meter),
        V.field('Repeat master password', pw2),
        h('div', { class: 'field' }, h('label', null, 'Unlock cost (Argon2 memory): ', memLabel), mem,
          h('div', { class: 'row' }, measure, est),
          h('div', { class: 'help' }, 'More memory makes guessing slower for an attacker and unlocking slower for you. 64 MiB is a sensible default.')),
        info.needs_token ? V.field('Setup token', token, 'Printed by veil serve at startup. Required because you are not connecting from the server itself.') : null,
        err,
        h('div', { class: 'buttons' }, submit)
      );
      root.appendChild(h('div', { class: 'auth' }, V.lockup(),
        h('div', null, h('h1', null, 'Set up your vault'),
          h('p', { class: 'help' }, 'Choose the master password that protects your identities. veil never stores it and cannot reset it.')),
        h('div', { class: 'card' }, form)));
    },
    showRecovery: function (root, key, instanceId) {
      V.clear(root);
      root.appendChild(h('div', { class: 'narrow' },
        h('h1', null, 'Vault created'),
        V.recoveryScreen(key, instanceId, () => {
          if (V.state.session) V.go('#/identities'); else V.go('#/unlock');
        })));
    }
  };
})();
