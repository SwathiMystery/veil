/* Identity detail: breadcrumb and monogram header, underline tabs, alias
   card with controls and counters, credentials (username, password with a
   strength hint, TOTP with the countdown ring), notes and fields, sites,
   contacts; plus the Messages and Contacts tabs. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  function row(name, value, ops) {
    return h('div', { class: 'cred-row' }, h('div', { class: 'name' }, name), h('div', { class: 'value' }, value), h('div', { class: 'ops' }, ops));
  }

  function labelled(text) { return h('div', { class: 'card-label' }, text); }

  V.views.identity = {
    destroy: function () { this.stopTOTP(); },
    stopTOTP: function () { if (this.totpTimer) { clearInterval(this.totpTimer); this.totpTimer = null; } },

    render: function (root, params) {
      var self = this;
      this.id = params.id;
      this.tab = params.tab || 'overview';
      this.stopTOTP();
      root.appendChild(V.spinner());
      return V.api('GET', '/v1/identities/' + this.id).then((it) => {
        self.it = it;
        return Promise.all([
          it.alias ? V.api('GET', '/v1/aliases/' + it.alias.id).catch(() => null) : null,
          V.api('GET', '/v1/destinations').catch(() => []),
          V.api('GET', '/v1/domains').catch(() => [])
        ]);
      }).then((res) => {
        self.alias = res[0];
        self.dests = res[1] || [];
        self.domains = res[2] || [];
        self.draw(root);
      });
    },

    patch: function (body, msg) {
      var self = this;
      return V.api('PATCH', '/v1/identities/' + this.id, body).then((it) => {
        self.it = it;
        if (msg) V.toast(msg);
        V.render();
      }, V.fail);
    },

    patchAlias: function (body, msg) {
      var self = this;
      return V.api('PATCH', '/v1/aliases/' + this.alias.id, body).then((a) => {
        self.alias = a;
        if (msg) V.toast(msg);
        V.render();
      }, V.fail);
    },

    generate: function (fieldName) {
      return V.api('POST', '/v1/identities/' + this.id + '/generate', { field: fieldName }).then(() => {
        V.toast('New ' + fieldName + ' generated');
        V.render();
      }, V.fail);
    },

    draw: function (root) {
      var self = this, it = this.it, a = this.alias;
      V.clear(root);
      var deleted = !!it.deleted_at;
      var name = it.label || '(no label)';

      root.appendChild(h('div', { class: 'crumbs' }, h('a', { href: deleted ? '#/trash' : '#/identities' }, deleted ? 'Trash' : 'Identities'), h('span', null, '/'), h('span', null, name)));
      var title = h('div', { class: 'id-title' },
        h('h1', null, name),
        B({ class: 'star' + (it.favorite ? ' on' : ''), 'aria-label': it.favorite ? 'Remove from favorites' : 'Add to favorites', onClick: () => { self.patch({ favorite: !it.favorite }); } }, V.icon('star', 18)),
        it.is_default ? h('span', { class: 'pill' }, 'default') : B({ class: 'small ghost', disabled: deleted, onClick: () => { self.patch({ is_default: true }, 'Set as default'); } }, 'Set as default'),
        B({ class: 'small ghost', disabled: deleted, onClick: () => { self.renameDialog(); } }, 'Rename'));
      var meta = h('div', { class: 'id-meta' },
        it.sites && it.sites[0] ? h('span', { class: 'pill accent site' }, it.sites[0]) : null,
        h('span', null, 'Created ' + V.fmtDate(it.created_at)),
        h('span', null, 'Last mail ' + V.fmtAgo(a && a.last_inbound_at)));
      var action = deleted ? B({ class: 'primary', onClick: () => {
        V.api('POST', '/v1/identities/' + it.id + '/restore').then(V.done('Restored'), V.fail);
      } }, 'Restore') : B({ class: 'danger', onClick: () => {
        V.confirm('Move "' + (it.label || 'this identity') + '" to the trash? Its alias stops receiving mail. You can restore it within 30 days.', 'Delete identity', 'Delete').then((ok) => {
          if (!ok) return;
          V.api('DELETE', '/v1/identities/' + it.id).then(() => { V.toast('Moved to trash'); V.go('#/identities'); }, V.fail);
        });
      } }, 'Delete');
      root.appendChild(h('div', { class: 'id-head' },
        h('div', { class: 'who' }, h('div', { class: 'monogram', 'aria-hidden': 'true' }, (it.label || '?').trim().charAt(0).toUpperCase() || '?'), h('div', { class: 'grow' }, title, meta)),
        h('div', { class: 'actions' }, action)));
      if (deleted) root.appendChild(h('div', { class: 'notice' }, 'This identity is in the trash since ' + V.fmtTime(it.deleted_at) + '. Restore it to make changes.'));

      var base = '#/identities/' + it.id;
      root.appendChild(h('div', { class: 'tabs' },
        h('a', { href: base, class: this.tab === 'overview' ? 'active' : '' }, 'Overview'),
        h('a', { href: base + '/messages', class: this.tab === 'messages' ? 'active' : '' }, 'Messages'),
        h('a', { href: base + '/contacts', class: this.tab === 'contacts' ? 'active' : '' }, 'Contacts')));

      if (this.tab === 'messages') return this.drawMessages(root);
      if (this.tab === 'contacts') return this.drawContacts(root);

      root.appendChild(h('div', { class: 'detail-grid' },
        h('div', { class: 'col' }, this.aliasCard(), h('div', { class: 'card creds' }, this.usernameRow(), this.passwordRow(), this.totpRow())),
        h('div', { class: 'col' }, this.notesCard(), this.sitesCard(), this.contactsCard())));
      root.appendChild(h('p', { class: 'help' }, 'Created ' + V.fmtTime(it.created_at) + ', updated ' + V.fmtTime(it.updated_at) + '. Id ' + it.id));
    },

    renameDialog: function () {
      var self = this;
      var input = h('input', { type: 'text', value: this.it.label, placeholder: 'Label' });
      V.modal({ title: 'Rename identity', body: V.field('Label', input), onSubmit: () => { return self.patch({ label: input.value.trim() }, 'Label saved'); } });
    },

    aliasCard: function () {
      var self = this, it = this.it, a = this.alias, deleted = !!it.deleted_at;
      var card = h('div', { class: 'card' });
      if (!it.alias) {
        card.appendChild(h('div', { class: 'card-head' }, labelled('Email alias'), B({ class: 'small', disabled: deleted, onClick: () => {
          V.api('POST', '/v1/aliases', { identity_id: it.id }).then(V.done('Alias created'), V.fail);
        } }, 'Add alias')));
        card.appendChild(h('div', { class: 'muted small' }, 'No alias yet. Add one to receive mail for this identity.'));
        return card;
      }
      var ref = it.alias;
      var domain = this.domains.filter((d) => ref.address.split('@')[1] === d.name)[0];
      var hasInbox = domain ? domain.caps.inbox : (ref.domain_backend !== 'cloudflare_rules');
      card.appendChild(h('div', { class: 'card-head' }, labelled('Email alias'), h('div', { class: 'row' },
        B({ class: 'small', onClick: () => { V.copy(ref.address, 'Alias'); } }, 'Copy'),
        B({ class: 'small', disabled: deleted, onClick: () => {
          V.confirm('Generate a new alias address? The current address ' + ref.address + ' is burned immediately and will reject all mail.', 'New alias address', 'Burn and generate').then((ok) => { if (ok) self.generate('email'); });
        } }, 'Regenerate'),
        B({ class: 'small danger', disabled: deleted, onClick: () => {
          V.confirm('Delete the alias ' + ref.address + '? Mail to it is rejected from now on. The address can be restored for 30 days.', 'Delete alias', 'Delete').then((ok) => {
            if (!ok) return;
            V.api('DELETE', '/v1/aliases/' + ref.id).then(V.done('Alias deleted'), V.fail);
          });
        } }, 'Delete'))));
      card.appendChild(h('div', { class: 'alias-big' }, V.aliasDot(ref, a), h('span', { class: 'break' }, ref.address),
        a && a.backend && a.backend.error ? h('span', { class: 'pill danger', title: a.backend.error }, 'sync error') : null));
      if (a) {
        var status = V.select({ onChange: () => { self.patchAlias({ status: status.value }, 'Alias ' + status.value); } }, [['active', 'Active'], ['disabled', 'Disabled']], a.status);
        var controls = h('div', { class: 'controls' }, V.field('Status', status));
        if (hasInbox) {
          var fwd = V.select({ onChange: () => { self.patchAlias({ forward: fwd.value === '1' }, fwd.value === '1' ? 'Forwarding on' : 'Forwarding off, mail stays in the veil inbox'); } }, [['1', 'On, to your destination'], ['0', 'Off, keep in inbox']], a.forward ? '1' : '0');
          controls.appendChild(V.field('Forwarding', fwd));
          var policy = V.select({ onChange: () => { self.patchAlias({ policy: policy.value }, 'Policy saved'); } },
            [['unrestricted', 'Unrestricted: everyone gets through'], ['approval', 'Approval: hold until you say yes'], ['locked', 'Locked: drop unknown senders']], a.policy);
          controls.appendChild(V.field('Policy for new senders', policy));
        }
        var dest = V.select({ onChange: () => { self.patchAlias({ destination_id: dest.value }, 'Destination saved'); } },
          [['', 'Default destination']].concat(this.dests.filter((d) => d.verified_at).map((d) => [d.id, d.address])), a.destination_id || '');
        controls.appendChild(V.field('Destination', dest));
        if (hasInbox) {
          var fromName = h('input', { type: 'text', value: a.from_name || '', placeholder: 'Shown instead of the alias', onChange: () => { self.patchAlias({ from_name: fromName.value }, 'Display name saved'); } });
          controls.appendChild(V.field('Display name on replies', fromName));
        }
        card.appendChild(controls);
        var c = a.counters || {};
        card.appendChild(h('div', { class: 'counters' },
          h('span', null, h('b', null, String(c.forwarded || 0)), ' forwarded'), h('span', null, h('b', null, String(c.held || 0)), ' held'),
          h('span', null, h('b', null, String(c.blocked || 0)), ' blocked'), h('span', null, h('b', null, String(c.replied || 0)), ' replied'),
          h('span', null, 'Last inbound ' + V.fmtAgo(a.last_inbound_at))));
      }
      return card;
    },

    usernameRow: function () {
      var self = this, it = this.it;
      var input = h('input', { type: 'text', class: 'inline-edit', value: it.username || '', placeholder: 'none', 'aria-label': 'Username', readOnly: !!it.deleted_at, onChange: () => { self.patch({ username: input.value }, 'Username saved'); } });
      return row('Username', input, [
        B({ class: 'small', disabled: !it.username, onClick: () => { V.copy(it.username, 'Username'); } }, 'Copy'),
        B({ class: 'small ghost', disabled: !!it.deleted_at, onClick: () => { self.generate('username'); } }, 'Generate'),
        B({ class: 'small ghost danger-text', disabled: !it.username || !!it.deleted_at, onClick: () => { self.patch({ username: '' }, 'Username removed'); } }, 'Delete')
      ]);
    },

    passwordRow: function () {
      var self = this, it = this.it;
      var mv = V.maskedValue(it.password);
      var hint = null;
      if (it.password) {
        var st = V.passwordStrength(it.password);
        hint = h('span', { class: 'hint ' + (st.score >= 3 ? 'ok-text' : st.score === 2 ? 'warn-text' : 'danger-text') }, st.label.split(' ')[0].toLowerCase() + ', ' + it.password.length + ' chars');
      }
      var hist = it.password_history || [];
      var histList = h('div', { class: 'hidden small stack' });
      hist.forEach((p) => {
        histList.appendChild(h('div', { class: 'row' }, h('span', { class: 'mono' }, p.password), h('span', { class: 'muted' }, 'replaced ' + V.fmtTime(p.replaced_at)),
          B({ class: 'small', onClick: () => { V.copy(p.password, 'Old password'); } }, 'Copy')));
      });
      if (!hist.length) histList.appendChild(h('span', { class: 'muted' }, 'No previous passwords.'));
      var value = h('div', null, h('div', { class: 'row' }, mv.value, hint), histList);
      var ops = mv.ops.concat([
        B({ class: 'small ghost', onClick: () => { histList.classList.toggle('hidden'); } }, 'History'),
        B({ class: 'small ghost', disabled: !!it.deleted_at, onClick: () => {
          var input = h('input', { type: 'text', value: it.password || '', class: 'mono', autocomplete: 'off' });
          V.modal({ title: 'Set password', body: V.field('Password', input, 'The current password is kept in the history.'), onSubmit: () => {
            return self.patch({ password: input.value }, 'Password saved');
          } });
        } }, 'Edit'),
        B({ class: 'small ghost', disabled: !!it.deleted_at, onClick: () => { self.generate('password'); } }, 'Generate'),
        B({ class: 'small ghost danger-text', disabled: !it.password || !!it.deleted_at, onClick: () => { self.patch({ password: '' }, 'Password removed'); } }, 'Delete')
      ]);
      return row('Password', value, ops);
    },

    totpRow: function () {
      var self = this, it = this.it;
      if (!it.totp) {
        return row('Two-factor', h('span', { class: 'muted small' }, 'No authenticator secret'), [
          B({ class: 'small', disabled: !!it.deleted_at, onClick: () => { self.addTOTP(); } }, 'Add')]);
      }
      var code = h('span', { class: 'code' }, '------');
      var ns = 'http://www.w3.org/2000/svg';
      var svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('class', 'ring'); svg.setAttribute('viewBox', '0 0 40 40'); svg.setAttribute('role', 'img');
      var track = document.createElementNS(ns, 'circle');
      track.setAttribute('class', 'track'); track.setAttribute('cx', '20'); track.setAttribute('cy', '20'); track.setAttribute('r', '16');
      var arcEl = document.createElementNS(ns, 'circle');
      arcEl.setAttribute('class', 'arc'); arcEl.setAttribute('cx', '20'); arcEl.setAttribute('cy', '20'); arcEl.setAttribute('r', '16');
      var circ = (2 * Math.PI * 16).toFixed(2);
      arcEl.setAttribute('stroke-dasharray', circ);
      svg.appendChild(track); svg.appendChild(arcEl);
      var left = h('span', null, '');
      var current = { code: '', seconds_left: 0, period: it.totp.period || 30 };
      function show() {
        left.textContent = current.seconds_left + ' s';
        svg.setAttribute('aria-label', current.seconds_left + ' seconds left');
        arcEl.setAttribute('stroke-dashoffset', (parseFloat(circ) * (1 - current.seconds_left / current.period)).toFixed(2));
      }
      function tick() {
        if (current.seconds_left <= 0) { fetchCode(); return; }
        current.seconds_left--;
        show();
      }
      function fetchCode() {
        V.rawApi('GET', '/v1/identities/' + it.id + '/totp').then((r) => {
          current = { code: r.code, seconds_left: r.seconds_left, period: r.period || it.totp.period || 30 };
          code.textContent = r.code.length === 6 ? r.code.slice(0, 3) + ' ' + r.code.slice(3) : r.code;
          show();
        }, (e) => {
          if (e.status === 423) { code.textContent = 'locked'; self.stopTOTP(); return; }
          code.textContent = 'error'; left.textContent = V.errorMessage(e);
        });
      }
      fetchCode();
      this.stopTOTP();
      this.totpTimer = setInterval(tick, 1000);
      var value = h('div', { class: 'totp' }, svg, code,
        h('span', { class: 'small muted' }, left, ', ' + (it.totp.issuer ? it.totp.issuer + ', ' : '') + (it.totp.algorithm || 'SHA1') + ', ' + (it.totp.digits || 6) + ' digits, ' + (it.totp.period || 30) + ' s'));
      return row('Two-factor', value, [
        B({ class: it.deleted_at ? 'small' : 'small primary', onClick: () => { if (current.code) V.copy(current.code, 'Code'); } }, 'Copy code'),
        B({ class: 'small ghost', onClick: () => { V.copy(it.totp.uri, 'otpauth URI'); } }, 'Copy URI'),
        B({ class: 'small ghost danger-text', disabled: !!it.deleted_at, onClick: () => {
          V.confirm('Remove the authenticator secret? Make sure you can still sign in to the site without it.', 'Remove TOTP', 'Remove').then((ok) => {
            if (!ok) return;
            V.api('DELETE', '/v1/identities/' + it.id + '/totp').then(V.done('TOTP removed'), V.fail);
          });
        } }, 'Delete')
      ]);
    },

    addTOTP: function () {
      var it = this.it;
      var uri = h('input', { type: 'text', placeholder: 'otpauth://totp/...', class: 'mono', autocomplete: 'off' });
      var secret = h('input', { type: 'text', placeholder: 'JBSWY3DPEHPK3PXP', class: 'mono', autocomplete: 'off' });
      var issuer = h('input', { type: 'text', placeholder: 'Site name' });
      var digits = V.select(null, [['6', '6'], ['7', '7'], ['8', '8']], '6');
      var period = V.select(null, [['30', '30 s'], ['60', '60 s'], ['15', '15 s']], '30');
      var algo = V.select(null, [['SHA1', 'SHA1'], ['SHA256', 'SHA256'], ['SHA512', 'SHA512']], 'SHA1');
      var body = h('div', null,
        V.field('otpauth URI', uri, 'Paste the URI from the QR code, or fill in the secret below instead.'),
        h('p', { class: 'help' }, 'Or enter the secret by hand:'),
        V.field('Secret (base32)', secret),
        h('div', { class: 'grid2' }, V.field('Issuer', issuer), V.field('Digits', digits), V.field('Period', period), V.field('Algorithm', algo)));
      V.modal({ title: 'Add TOTP', body: body, submit: 'Add', onSubmit: () => {
        var req;
        if (uri.value.trim()) req = { otpauth_uri: uri.value.trim() };
        else if (secret.value.trim()) req = { secret: secret.value.replace(/\s+/g, ''), issuer: issuer.value, digits: parseInt(digits.value, 10), period: parseInt(period.value, 10), algorithm: algo.value };
        else throw new Error('Enter a URI or a secret.');
        return V.api('PUT', '/v1/identities/' + it.id + '/totp', req).then(V.done('TOTP added'));
      } });
    },

    notesCard: function () {
      var self = this, it = this.it, deleted = !!it.deleted_at;
      var ta = h('textarea', { class: 'notes', placeholder: 'Notes', 'aria-label': 'Notes', readOnly: deleted }, it.notes || '');
      var save = B({ class: 'small hidden', onClick: () => { self.patch({ notes: ta.value }, 'Notes saved'); } }, 'Save notes');
      ta.addEventListener('input', () => { save.classList.toggle('hidden', ta.value === (it.notes || '')); });
      var card = h('div', { class: 'card' },
        h('div', { class: 'card-head' }, labelled('Notes and fields'), h('div', { class: 'row' }, save,
          B({ class: 'small ghost', disabled: !it.notes, onClick: () => { V.copy(it.notes, 'Notes'); } }, 'Copy notes'),
          B({ class: 'small ghost danger-text', disabled: !it.notes || deleted, onClick: () => { self.patch({ notes: '' }, 'Notes cleared'); } }, 'Clear'),
          B({ class: 'small', disabled: deleted, onClick: () => { self.fieldDialog(null); } }, 'Add field'))),
        ta);
      var fields = (it.fields || []).slice().sort((a, b) => a.position - b.position);
      var list = h('div', { class: 'kvs' });
      if (!fields.length) list.appendChild(h('div', { class: 'muted small' }, 'No custom fields. Add addresses, dates, URLs or anything else the site asked for.'));
      fields.forEach((f) => {
        var valueNode, ops;
        if (f.sensitive) {
          var mv = V.maskedValue(f.value);
          valueNode = mv.value; ops = mv.ops;
        } else {
          valueNode = h('span', { class: 'break' }, f.kind === 'url' ? h('a', { href: /^https?:\/\//i.test(f.value) ? f.value : '#', target: '_blank', rel: 'noopener noreferrer' }, f.value) : f.value);
          ops = [B({ class: 'small ghost', onClick: () => { V.copy(f.value, f.label); } }, 'Copy')];
        }
        ops.forEach((b) => { b.classList.add('ghost'); });
        ops.push(B({ class: 'small ghost', disabled: deleted, onClick: () => { self.fieldDialog(f); } }, 'Edit'));
        ops.push(B({ class: 'small ghost danger-text', disabled: deleted, onClick: () => {
          V.api('DELETE', '/v1/fields/' + f.id).then(V.done('Field removed'), V.fail);
        } }, 'Delete'));
        list.appendChild(h('div', { class: 'kv' }, h('span', { class: 'k', title: f.kind }, f.label), h('span', { class: 'v' }, valueNode, ops)));
      });
      card.appendChild(list);
      return card;
    },

    fieldDialog: function (f) {
      var it = this.it;
      var kind = V.select(null, [['text', 'Text'], ['note', 'Note'], ['address', 'Address'], ['date', 'Date (YYYY-MM-DD)'], ['url', 'URL']], f ? f.kind : 'text');
      var label = h('input', { type: 'text', value: f ? f.label : '', placeholder: 'Label' });
      var value = f && f.kind === 'note' ? h('textarea', null, f.value) : h('input', { type: 'text', value: f ? f.value : '' });
      var sensitive = h('input', { type: 'checkbox', checked: f ? f.sensitive : false });
      var body = h('div', null,
        f ? null : V.field('Kind', kind),
        V.field('Label', label),
        V.field('Value', value),
        h('label', { class: 'row small' }, sensitive, 'Sensitive (masked until revealed)'));
      V.modal({ title: f ? 'Edit field' : 'Add field', body: body, submit: f ? 'Save' : 'Add', onSubmit: () => {
        if (!label.value.trim()) throw new Error('Label is required.');
        if ((f ? f.kind : kind.value) === 'date' && !/^\d{4}-\d{2}-\d{2}$/.test(value.value.trim())) throw new Error('Dates use the form YYYY-MM-DD.');
        var p = f ? V.api('PATCH', '/v1/fields/' + f.id, { label: label.value.trim(), value: value.value, sensitive: sensitive.checked })
          : V.api('POST', '/v1/identities/' + it.id + '/fields', { kind: kind.value, label: label.value.trim(), value: value.value, sensitive: sensitive.checked });
        return p.then(() => { V.toast(f ? 'Field saved' : 'Field added'); V.render(); });
      } });
    },

    sitesCard: function () {
      var self = this, it = this.it;
      var sites = it.sites || [];
      var list = h('div', { class: 'sites' });
      sites.forEach((s) => {
        list.appendChild(h('span', { class: 'pill lg' }, s, it.deleted_at ? null : B({ 'aria-label': 'Remove ' + s, title: 'Remove', onClick: () => {
          self.patch({ sites: sites.filter((x) => x !== s) }, 'Site removed');
        } }, V.icon('x', 12))));
      });
      if (!sites.length) list.appendChild(h('span', { class: 'muted small' }, 'No sites yet.'));
      var input = h('input', { type: 'text', placeholder: 'example.com', 'aria-label': 'Site to add', class: 'grow' });
      var form = h('form', { class: 'sites-form', onSubmit: (ev) => {
        ev.preventDefault();
        var v = input.value.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
        if (!v) return;
        if (sites.indexOf(v) >= 0) { V.toast('Already listed'); return; }
        self.patch({ sites: sites.concat([v]) }, 'Site added');
      } }, input, h('button', { type: 'submit', class: 'dashed', disabled: !!it.deleted_at }, 'Add site'));
      return h('div', { class: 'card' }, labelled('Sites'), h('div', { class: 'stack' }, list, form),
        h('div', { class: 'note' }, 'The extension offers this identity on these hosts and refuses fills from other origins.'));
    },

    contactsCard: function () {
      var it = this.it;
      var card = h('div', { class: 'card' }, labelled('Contacts'));
      if (!it.alias) { card.appendChild(h('div', { class: 'muted small' }, 'No alias, so no contacts.')); return card; }
      var list = h('div', null, V.spinner());
      card.appendChild(list);
      card.appendChild(h('div', { class: 'note' }, 'Each contact has a reverse alias. Reply from your mailbox and it arrives as ', h('span', { class: 'mono' }, it.alias.address.split('@')[0] + '@'), '. ', h('a', { href: '#/identities/' + it.id + '/contacts' }, 'All contacts')));
      V.api('GET', '/v1/aliases/' + it.alias.id + '/contacts').then((all) => {
        V.clear(list);
        if (!all.length) { list.appendChild(h('div', { class: 'muted small' }, 'Contacts appear when someone writes to the alias.')); return; }
        all.slice(0, 6).forEach((c) => {
          var cls = c.status === 'approved' ? 'ok' : c.status === 'blocked' ? 'danger' : 'warn';
          list.appendChild(h('div', { class: 'contact-line' }, h('span', { class: 'dot ' + (cls === 'ok' ? 'active' : cls === 'danger' ? 'unsynced' : 'pending') }), h('span', { class: 'addr' }, c.name || c.address), h('span', { class: 'word ' + cls + '-text' }, c.status)));
        });
        if (all.length > 6) list.appendChild(h('div', { class: 'muted small' }, 'and ' + (all.length - 6) + ' more'));
      }, (e) => { V.clear(list); list.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
      return card;
    },

    drawMessages: function (root) {
      var it = this.it;
      var wrap = h('div', null, V.spinner());
      root.appendChild(wrap);
      if (!it.alias) { V.clear(wrap); wrap.appendChild(h('div', { class: 'card' }, V.emptyState('This identity has no alias, so it has no inbox.'))); return; }
      return V.api('GET', '/v1/identities/' + it.id + '/messages?limit=200').then((res) => {
        var items = Array.isArray(res) ? res : (res && res.items) || [];
        V.clear(wrap);
        if (!items.length) { wrap.appendChild(h('div', { class: 'card' }, V.emptyState('No messages for ' + it.alias.address + ' yet.'))); return; }
        wrap.appendChild(h('div', { class: 'msglist' }, items.map((m) => { return V.messageRow(m, false, () => { V.go('#/inbox/' + m.id); }); })));
      });
    },

    drawContacts: function (root) {
      var self = this, it = this.it;
      var wrap = h('div', null, V.spinner());
      root.appendChild(wrap);
      if (!it.alias) { V.clear(wrap); wrap.appendChild(h('div', { class: 'card' }, V.emptyState('This identity has no alias, so it has no contacts.'))); return; }
      return V.api('GET', '/v1/aliases/' + it.alias.id + '/contacts').then((list) => {
        V.clear(wrap);
        wrap.appendChild(h('div', { class: 'toolbar' },
          h('span', { class: 'help grow' }, 'Each contact has a reverse alias. Mail you send to it from a verified destination is relayed to the contact from ' + it.alias.address + '.'),
          B({ onClick: () => { self.newContact(); } }, 'New contact')));
        if (!list.length) { wrap.appendChild(h('div', { class: 'card' }, V.emptyState('No contacts yet. Contacts appear when someone writes to the alias.'))); return; }
        var tbody = h('tbody');
        list.forEach((c) => {
          var pillCls = c.status === 'approved' ? 'ok' : c.status === 'blocked' ? 'danger' : 'warn';
          function setStatus(s) {
            V.api('PATCH', '/v1/contacts/' + c.id, { status: s }).then(() => { V.toast('Contact ' + s); V.render(); }, V.fail);
          }
          tbody.appendChild(h('tr', null,
            h('td', { class: 'break' }, h('div', null, c.address), c.name ? h('div', { class: 'small muted' }, c.name) : null),
            h('td', null, h('span', { class: 'pill ' + pillCls }, c.status)),
            h('td', { class: 'break' }, h('div', { class: 'cell' }, h('span', { class: 'mono' }, c.reverse_alias), B({ class: 'icon-btn', 'aria-label': 'Copy reverse alias', title: 'Copy reverse alias', onClick: () => { V.copy(c.reverse_alias, 'Reverse alias'); } }, V.icon('copy', 15)))),
            h('td', { class: 'nowrap hide-phone dim' }, 'in ' + c.n_in + ', out ' + c.n_out),
            h('td', { class: 'nowrap hide-phone dim' }, V.fmtAgo(c.last_inbound_at || c.first_seen_at)),
            h('td', { class: 'actions' },
              c.status !== 'approved' ? B({ class: 'small', onClick: () => { setStatus('approved'); } }, 'Approve') : null,
              c.status !== 'blocked' ? B({ class: 'small danger', onClick: () => { setStatus('blocked'); } }, 'Block') : B({ class: 'small', onClick: () => { setStatus('pending'); } }, 'Unblock'),
              B({ class: 'small ghost', title: 'Delete contact', onClick: () => {
                V.confirm('Delete contact ' + c.address + '? Its reverse alias stops working.', 'Delete contact', 'Delete').then((ok) => {
                  if (!ok) return;
                  V.api('DELETE', '/v1/contacts/' + c.id).then(V.done(), V.fail);
                });
              } }, 'Delete'))));
        });
        wrap.appendChild(V.table(['Address', 'Status', 'Reverse alias', ['Messages', 'hide-phone'], ['Last seen', 'hide-phone'], ['', 'actions']], tbody));
      });
    },

    newContact: function () {
      var it = this.it;
      var address = h('input', { type: 'email', placeholder: 'someone@example.com', required: true });
      var name = h('input', { type: 'text', placeholder: 'Optional' });
      V.modal({ title: 'New contact', body: h('div', null, V.field('Address', address), V.field('Name', name),
        h('p', { class: 'help' }, 'You get a reverse alias to paste into any mail client. Mail sent to it from a verified destination reaches the contact from your alias.')),
        submit: 'Create', onSubmit: () => {
          return V.api('POST', '/v1/aliases/' + it.alias.id + '/contacts', { address: address.value.trim(), name: name.value.trim() }).then((res) => {
            V.modal({ title: 'Reverse alias', body: h('div', null,
              h('p', null, 'Write to this address from a verified destination and the mail goes to ' + address.value.trim() + ' from ' + it.alias.address + '.'),
              h('div', { class: 'keybox' }, res.reverse_alias),
              B({ onClick: () => { V.copy(res.reverse_alias, 'Reverse alias'); } }, 'Copy')),
              submit: false, cancel: 'Done' }).then(V.done());
          });
        } });
    }
  };
})();
