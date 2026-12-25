/* Identities list: stat strip, search as you type ("/" focuses it), filter
   pills, table with multi-select and per-row copy buttons, New identity. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  var state = { q: '', filter: 'all', selected: {} };
  var FILTERS = [['all', 'All'], ['favorites', 'Favorites'], ['alias', 'Has alias'], ['totp', 'Has 2FA'], ['approval', 'Approval policy']];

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
        V.api('GET', '/v1/destinations').catch(() => []),
        V.rawApi('GET', '/v1/requests').catch(() => null)
      ]).then((res) => {
        // The "Waiting for you" tile reads V.state.requestsCount, which the
        // sidebar badge fills in only after the screen has drawn; load it
        // here too so a fresh page does not show 0 next to a badge of 2.
        if (Array.isArray(res[3])) V.state.requestsCount = res[3].length;
        self.items = res[0];
        self.aliases = {};
        (res[1] || []).forEach((a) => { self.aliases[a.id] = a; });
        self.dests = {};
        (res[2] || []).forEach((d) => { self.dests[d.id] = d; });
        V.setCount(self.items.length);
        self.draw(root);
      });
    },

    draw: function (root) {
      var self = this;
      V.clear(root);
      root.appendChild(h('div', { class: 'page-head' },
        h('div', null, h('h1', null, 'Identities'), h('div', { class: 'subtitle' }, 'One per site. Each with its own alias, login and codes.')),
        h('div', { class: 'actions' },
          h('a', { href: '#/settings/import', class: 'btn' }, 'Import CSV'),
          B({ class: 'primary', onClick: () => { self.newDialog(); } }, V.icon('plus'), 'New identity'))));
      root.appendChild(this.stats());
      var search = h('input', { type: 'search', placeholder: 'Search label, site or username', value: state.q, 'aria-label': 'Search identities', onInput: () => {
        state.q = search.value; self.drawTable();
      } });
      var pills = h('div', { class: 'pills' }, FILTERS.map((f) => {
        return B({ class: 'chip' + (state.filter === f[0] ? ' on' : ''), dataset: { filter: f[0] }, onClick: () => {
          state.filter = f[0];
          pills.querySelectorAll('.chip').forEach((c) => { c.classList.toggle('on', c.dataset.filter === f[0]); });
          self.drawTable();
        } }, f[1]);
      }));
      root.appendChild(h('div', { class: 'toolbar' }, h('label', { class: 'search' }, V.icon('search'), search, h('span', { class: 'kbd', 'aria-hidden': 'true' }, '/')), pills));
      this.bulk = h('div', { class: 'toolbar hidden' },
        h('span', { class: 'muted small', id: 'bulk-count' }),
        B({ class: 'small danger', onClick: () => { self.bulkDelete(); } }, 'Delete'),
        B({ class: 'small', onClick: () => { self.bulkDisable(); } }, 'Disable alias'));
      root.appendChild(this.bulk);
      this.tableWrap = h('div');
      root.appendChild(this.tableWrap);
      this.drawTable();
    },

    // stats draws the four tiles from what the screen already loaded; no
    // extra requests. "Waiting for you" is the held badge count.
    stats: function () {
      var self = this, items = this.items;
      var day = new Date(); day.setHours(0, 0, 0, 0);
      var since = day.getTime() / 1000;
      var full = Object.keys(this.aliases).map((k) => self.aliases[k]);
      var active = full.filter((a) => a.status === 'active').length;
      var today = full.filter((a) => a.last_inbound_at >= since).length;
      var held = full.reduce((n, a) => n + ((a.counters && a.counters.held) || 0), 0);
      var totp = items.filter((i) => i.has_totp).length;
      var domains = {};
      full.forEach((a) => { var d = (a.address || '').split('@')[1]; if (d) domains[d] = (domains[d] || 0) + 1; });
      var top = Object.keys(domains).sort((a, b) => domains[b] - domains[a])[0];
      var waiting = V.state.requestsCount || 0;
      function tile(label, num, sub, cls) {
        return h('div', { class: 'stat' }, h('div', { class: 'card-label' }, label), h('div', { class: 'stat-num' + (cls ? ' ' + cls : '') }, num), h('div', { class: 'stat-sub' }, sub));
      }
      return h('div', { class: 'stats' },
        tile('Identities', String(items.length), totp + ' with 2FA'),
        tile('Aliases', [String(active), ' ', h('small', null, 'active')], top ? 'on ' + top : 'no aliases yet'),
        tile('Mail today', String(today), today === 1 ? 'alias with new mail' : 'aliases with new mail'),
        tile('Waiting for you', String(waiting), waiting ? (held ? held + ' held, new senders asking' : 'new senders asking') : 'no senders waiting', waiting ? 'warn' : ''));
    },

    filtered: function () {
      var self = this, q = state.q.trim().toLowerCase(), f = state.filter;
      return this.items.filter((i) => {
        var a = i.alias ? self.aliases[i.alias.id] : null;
        if (f === 'favorites' && !i.favorite) return false;
        if (f === 'alias' && !i.alias) return false;
        if (f === 'totp' && !i.has_totp) return false;
        if (f === 'approval' && !(a && a.policy === 'approval')) return false;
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
        this.tableWrap.appendChild(h('div', { class: 'card' }, V.emptyState(this.items.length ? 'No identities match.' : 'No identities yet. Create one with New identity.')));
        this.updateBulk();
        return;
      }
      var all = h('input', { type: 'checkbox', 'aria-label': 'Select all', onChange: () => {
        rows.forEach((r) => { if (all.checked) state.selected[r.id] = true; else delete state.selected[r.id]; });
        self.drawTable();
      } });
      var tbody = h('tbody');
      rows.forEach((it) => {
        var alias = it.alias ? self.aliases[it.alias.id] : null;
        var dest = alias && alias.destination_id ? self.dests[alias.destination_id] : null;
        var heldN = alias && alias.counters ? alias.counters.held || 0 : 0;
        var cb = h('input', { type: 'checkbox', 'aria-label': 'Select', checked: !!state.selected[it.id], onChange: () => {
          if (cb.checked) state.selected[it.id] = true; else delete state.selected[it.id];
          self.updateBulk();
        } });
        var star = B({ class: 'star' + (it.favorite ? ' on' : ''), 'aria-label': it.favorite ? 'Remove from favorites' : 'Add to favorites', title: 'Favorite', onClick: () => {
          V.api('PATCH', '/v1/identities/' + it.id, { favorite: !it.favorite }).then((full) => {
            it.favorite = full.favorite; self.drawTable();
          }, V.fail);
        } }, V.icon('star', 14));
        var ops = h('td', { class: 'actions' });
        if (it.alias) ops.appendChild(B({ class: 'icon-btn', 'aria-label': 'Copy alias', title: 'Copy alias', onClick: () => { V.copy(it.alias.address, 'Alias'); } }, V.icon('copy', 15)));
        if (it.has_totp) ops.appendChild(B({ class: 'icon-btn', 'aria-label': 'Copy code', title: 'Copy code', onClick: () => {
          V.api('GET', '/v1/identities/' + it.id + '/totp').then((r) => { V.copy(r.code, 'Code'); }, V.fail);
        } }, V.icon('clock', 15)));
        tbody.appendChild(h('tr', { class: it.is_default ? 'is-default' : null },
          h('td', { class: 'check' }, cb),
          h('td', { class: 'check' }, star),
          h('td', null, h('div', { class: 'cell' }, h('a', { href: '#/identities/' + it.id, class: 'strong' }, it.label || '(no label)'),
            it.has_totp ? h('span', { class: 'pill accent', title: 'Has TOTP' }, '2FA') : null,
            it.is_default ? h('span', { class: 'pill', title: 'Default identity' }, 'default') : null)),
          h('td', { class: 'dim break' }, (it.sites && it.sites[0]) || h('span', { class: 'muted' }, 'no site')),
          h('td', null, it.alias ? h('div', { class: 'cell' }, aliasDot(it.alias, alias), h('span', { class: 'mono' }, it.alias.address), heldN ? h('span', { class: 'pill warn' }, heldN + ' held') : null) : h('span', { class: 'muted' }, 'none')),
          h('td', { class: 'hide-phone dim break' }, dest ? dest.address : ''),
          h('td', { class: 'hide-phone nowrap' + (alias && alias.last_inbound_at ? '' : ' muted') }, V.fmtAgo(alias && alias.last_inbound_at)),
          ops));
      });
      this.tableWrap.appendChild(V.table([all, ['', 'check'], 'Label', 'Site', 'Alias', ['Destination', 'hide-phone'], ['Last mail', 'hide-phone'], ['', 'actions']], tbody));
      this.updateBulk();
    },

    updateBulk: function () {
      var n = Object.keys(state.selected).length;
      this.bulk.classList.toggle('hidden', n === 0);
      var c = this.bulk.querySelector('#bulk-count');
      if (c) c.textContent = n + ' selected';
    },

    bulkDelete: function () {
      var ids = Object.keys(state.selected);
      V.confirm('Move ' + ids.length + (ids.length === 1 ? ' identity' : ' identities') + ' to the trash? Their aliases stop receiving mail. You can restore them within 30 days.', 'Delete identities', 'Delete').then((ok) => {
        if (!ok) return;
        return Promise.all(ids.map((id) => V.api('DELETE', '/v1/identities/' + id))).then(() => {
          state.selected = {};
          V.toast(ids.length + (ids.length === 1 ? ' identity' : ' identities') + ' moved to trash');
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
            h('div', { class: 'row' }, h('label', { class: 'row' }, wantEmail, 'Email alias'), h('label', { class: 'row' }, wantUser, 'Username'), h('label', { class: 'row' }, wantPass, 'Password'))),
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
