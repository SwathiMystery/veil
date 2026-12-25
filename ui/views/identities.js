/* Identities list: search as you type, chips, default identity card, table
   with multi-select, New identity dialog. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  var state = { q: '', favorites: false, hasAlias: false, selected: {} };

  // aliasDot classifies an alias for the status dot: active, disabled or
  // unsynced (red: a backend error or never synced).
  function aliasDot(ref, full) {
    if (!ref) return null;
    var cls = 'disabled';
    if (full && (full.backend.error || (!full.backend.synced_at && full.status === 'active'))) cls = 'unsynced';
    else if (ref.status === 'active') cls = 'active';
    var title = cls === 'unsynced' ? 'Not synced' + (full && full.backend.error ? ': ' + full.backend.error : '') : ref.status;
    return h('span', { class: 'dot ' + cls, title: title });
  }

  V.aliasDot = aliasDot;

  V.views.identities = {
    render: function (root) {
      var self = this;
      root.appendChild(V.spinner());
      return Promise.all([
        V.apiAll('/v1/identities'),
        V.apiAll('/v1/aliases').catch(() => []),
        V.api('GET', '/v1/destinations').catch(() => [])
      ]).then((res) => {
        self.items = res[0];
        self.aliases = {};
        (res[1] || []).forEach((a) => { self.aliases[a.id] = a; });
        self.dests = {};
        (res[2] || []).forEach((d) => { self.dests[d.id] = d; });
        self.draw(root);
      });
    },

    draw: function (root) {
      var self = this;
      V.clear(root);
      var search = h('input', { type: 'search', placeholder: 'Search label, site or username', value: state.q, onInput: () => {
        state.q = search.value; self.drawTable();
      } });
      var favChip = B({ class: 'chip' + (state.favorites ? ' on' : ''), onClick: () => {
        state.favorites = !state.favorites; favChip.classList.toggle('on', state.favorites); self.drawTable();
      } }, 'Favorites');
      var aliasChip = B({ class: 'chip' + (state.hasAlias ? ' on' : ''), onClick: () => {
        state.hasAlias = !state.hasAlias; aliasChip.classList.toggle('on', state.hasAlias); self.drawTable();
      } }, 'Has alias');
      var trashChip = h('a', { href: '#/trash', class: 'btn chip' }, 'Trash');
      var newBtn = B({ class: 'primary', onClick: () => { self.newDialog(); } }, 'New identity');

      root.appendChild(h('div', { class: 'page-head' }, h('h1', null, 'Identities'), newBtn));
      var def = this.items.filter((i) => i.is_default)[0];
      if (def) root.appendChild(this.defaultCard(def));
      root.appendChild(h('div', { class: 'toolbar' }, search, favChip, aliasChip, trashChip));
      this.bulk = h('div', { class: 'toolbar hidden' },
        h('span', { class: 'muted small', id: 'bulk-count' }),
        B({ class: 'small danger', onClick: () => { self.bulkDelete(); } }, 'Delete'),
        B({ class: 'small', onClick: () => { self.bulkDisable(); } }, 'Disable alias'));
      root.appendChild(this.bulk);
      this.tableWrap = h('div', { class: 'table-wrap' });
      root.appendChild(this.tableWrap);
      this.drawTable();
    },

    defaultCard: function (it) {
      var alias = it.alias ? this.aliases[it.alias.id] : null;
      return h('div', { class: 'card highlight' },
        h('div', { class: 'row between' },
          h('div', null, h('span', { class: 'pill' }, 'Default identity'), ' ', h('a', { href: '#/identities/' + it.id }, h('b', null, it.label || '(no label)'))),
          h('a', { href: '#/identities/' + it.id, class: 'small' }, 'Open')),
        h('div', { class: 'row small' },
          h('span', null, h('span', { class: 'label' }, 'Alias: '), it.alias ? [aliasDot(it.alias, alias), h('span', { class: 'mono' }, it.alias.address)] : h('span', { class: 'muted' }, 'none')),
          h('span', null, h('span', { class: 'label' }, 'Phone: '), it.phone ? it.phone.e164 : h('span', { class: 'muted' }, 'none')),
          it.username ? h('span', null, h('span', { class: 'label' }, 'Username: '), it.username) : null));
    },

    filtered: function () {
      var q = state.q.trim().toLowerCase();
      return this.items.filter((i) => {
        if (state.favorites && !i.favorite) return false;
        if (state.hasAlias && !i.alias) return false;
        if (!q) return true;
        var hay = [i.label, i.username].concat(i.sites || []).concat(i.alias ? [i.alias.address] : []).join(' ').toLowerCase();
        return hay.indexOf(q) >= 0;
      });
    },

    drawTable: function () {
      var self = this;
      var rows = this.filtered();
      V.clear(this.tableWrap);
      if (!rows.length) {
        this.tableWrap.appendChild(V.emptyState(this.items.length ? 'No identities match.' : 'No identities yet. Create one with New identity.'));
        this.updateBulk();
        return;
      }
      var all = h('input', { type: 'checkbox', onChange: () => {
        rows.forEach((r) => { if (all.checked) state.selected[r.id] = true; else delete state.selected[r.id]; });
        self.drawTable();
      } });
      var tbody = h('tbody');
      rows.forEach((it) => {
        var alias = it.alias ? self.aliases[it.alias.id] : null;
        var dest = alias && alias.destination_id ? self.dests[alias.destination_id] : null;
        var cb = h('input', { type: 'checkbox', checked: !!state.selected[it.id], onChange: () => {
          if (cb.checked) state.selected[it.id] = true; else delete state.selected[it.id];
          self.updateBulk();
        } });
        var star = B({ class: 'star' + (it.favorite ? ' on' : ''), title: it.favorite ? 'Remove from favorites' : 'Add to favorites', onClick: () => {
          V.api('PATCH', '/v1/identities/' + it.id, { favorite: !it.favorite }).then((full) => {
            it.favorite = full.favorite; self.drawTable();
          }, V.fail);
        } }, '*');
        tbody.appendChild(h('tr', null,
          h('td', { class: 'check' }, cb),
          h('td', { class: 'check' }, star),
          h('td', null, h('a', { href: '#/identities/' + it.id }, it.label || '(no label)'), it.has_totp ? h('span', { class: 'pill grey small', title: 'Has TOTP' }, '2FA') : null),
          h('td', { class: 'break' }, (it.sites && it.sites[0]) || h('span', { class: 'muted' }, 'no site')),
          h('td', { class: 'break' }, it.alias ? [aliasDot(it.alias, alias), h('span', { class: 'mono' }, it.alias.address)] : h('span', { class: 'muted' }, 'none')),
          h('td', { class: 'hide-phone break' }, dest ? dest.address : h('span', { class: 'muted' }, '')),
          h('td', { class: 'hide-phone nowrap' }, alias && alias.last_inbound_at ? V.fmtAgo(alias.last_inbound_at) : h('span', { class: 'muted' }, 'never')),
          h('td', { class: 'hide-phone nowrap' }, V.fmtDate(it.created_at))));
      });
      this.tableWrap.appendChild(V.table([all, ['', 'check'], 'Label', 'Site', 'Alias', ['Destination', 'hide-phone'], ['Last inbound', 'hide-phone'], ['Created', 'hide-phone']], tbody));
      this.updateBulk();
    },

    updateBulk: function () {
      var n = Object.keys(state.selected).length;
      this.bulk.classList.toggle('hidden', n === 0);
      var c = this.bulk.querySelector('#bulk-count');
      if (c) c.textContent = n + ' selected';
    },

    bulkDelete: function () {
      var self = this;
      var ids = Object.keys(state.selected);
      V.confirm('Move ' + V.plural(ids.length, 'identity') + ' to the trash? Their aliases stop receiving mail. You can restore them within 30 days.', 'Delete identities', 'Delete').then((ok) => {
        if (!ok) return;
        return Promise.all(ids.map((id) => V.api('DELETE', '/v1/identities/' + id))).then(() => {
          state.selected = {};
          V.toast(V.plural(ids.length, 'identity') + ' moved to trash');
          V.render();
        }, (e) => { V.toast(V.errorMessage(e), 'error'); V.render(); });
      });
    },

    bulkDisable: function () {
      var self = this;
      var aliasIds = Object.keys(state.selected).map((id) => {
        var it = self.items.filter((i) => i.id === id)[0];
        return it && it.alias ? it.alias.id : null;
      }).filter(Boolean);
      if (!aliasIds.length) { V.toast('None of the selected identities has an alias'); return; }
      Promise.all(aliasIds.map((id) => { return V.api('PATCH', '/v1/aliases/' + id, { status: 'disabled' }); })).then(() => {
        state.selected = {};
        V.toast(V.plural(aliasIds.length, 'alias') + ' disabled');
        V.render();
      }, (e) => { V.toast(V.errorMessage(e), 'error'); V.render(); });
    },

    newDialog: function () {
      Promise.all([
        V.api('GET', '/v1/domains').catch(() => []),
        V.api('GET', '/v1/destinations').catch(() => []),
        V.api('GET', '/v1/settings').catch(() => { return {}; })
      ]).then((res) => {
        var domains = res[0] || [], dests = (res[1] || []).filter((d) => d.verified_at), settings = res[2] || {};
        var label = h('input', { type: 'text', placeholder: 'Shop name, service, anything' });
        var site = h('input', { type: 'text', placeholder: 'example.com' });
        var wantEmail = h('input', { type: 'checkbox', checked: domains.length > 0 });
        var wantUser = h('input', { type: 'checkbox', checked: true });
        var wantPass = h('input', { type: 'checkbox', checked: true });
        var domain = V.select(null, [['', 'Default domain']].concat(domains.map((d) => [d.id, d.name + ' (' + d.backend.replace('_', ' ') + ')'])), settings.default_domain_id || '');
        var dest = V.select(null, [['', 'Default destination']].concat(dests.map((d) => [d.id, d.address + (d.is_default ? ' (default)' : '')])), settings.default_destination_id || '');
        var fmt = V.select(null, [['', 'Default format'], ['words', 'words (two words and a number)'], ['site', 'site (site name and a number)'], ['chars', 'chars (random letters)'], ['uuid', 'uuid']], settings.default_alias_format || '');
        var body = h('div', null,
          V.field('Label', label),
          V.field('Site', site, 'The site this identity is for. The extension matches on it.'),
          h('div', { class: 'field' }, h('label', null, 'Generate'),
            h('div', { class: 'row' }, h('label', null, wantEmail, 'Email alias'), h('label', null, wantUser, 'Username'), h('label', null, wantPass, 'Password'))),
          V.field('Domain', domain, domains.length ? null : 'Add a domain under Settings before creating aliases.'),
          V.field('Destination', dest, dests.length ? null : 'Add and verify a destination under Settings to receive forwarded mail.'),
          V.field('Alias format', fmt));
        V.modal({ title: 'New identity', body: body, submit: 'Create', onSubmit: () => {
          var want = [];
          if (wantEmail.checked) want.push('email');
          if (wantUser.checked) want.push('username');
          if (wantPass.checked) want.push('password');
          var req = { label: label.value.trim(), want: want };
          if (site.value.trim()) { req.host = site.value.trim(); req.sites = [site.value.trim()]; }
          if (domain.value) req.domain_id = domain.value;
          if (dest.value) req.destination_id = dest.value;
          if (fmt.value) req.alias_format = fmt.value;
          return V.api('POST', '/v1/identities', req).then((full) => {
            V.toast('Identity created');
            V.go('#/identities/' + full.id);
          });
        } });
      });
    }
  };
})();
