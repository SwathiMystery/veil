/* Inbox: pill tabs, filter bar, message cards, reading pane with auth check
   pills, sandboxed HTML iframe through /view/{id}?t=, attachments, Forward
   now, reply composer, raw download; Compose as alias. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  var filters = { identity_id: '', channel: '', status: '', q: '' };

  function statusPill(m, long) {
    var cls = m.status === 'held' ? 'warn' : (m.status === 'failed' || m.status === 'bounced' || m.status === 'discarded') ? 'danger' : m.status === 'forwarded' || m.status === 'sent' ? 'ok' : 'grey';
    return h('span', { class: 'pill ' + cls, title: 'Status' }, long && m.status === 'stored' ? 'stored, not forwarded' : m.status);
  }

  // checkPills turns the Authentication-Results header into one pill per
  // mechanism (dkim, dmarc, spf) plus the delivery state.
  function checkPills(m) {
    var out = [], seen = {}, mm, re = /\b(dkim|dmarc|spf)=([a-z]+)/gi;
    while ((mm = re.exec(m.auth_results || ''))) {
      var k = mm[1].toLowerCase(), v = mm[2].toLowerCase();
      if (seen[k]) continue;
      seen[k] = true;
      out.push(h('span', { class: 'pill ' + (v === 'pass' ? 'ok' : /fail|error/.test(v) ? 'danger' : 'grey'), title: m.auth_results }, k + ' ' + v));
    }
    if (!out.length) out.push(h('span', { class: 'pill grey', title: 'No authentication results' }, 'no auth results'));
    out.push(statusPill(m, true));
    if (m.outbox && m.outbox.last_error) out.push(h('span', { class: 'danger-text small' }, m.outbox.last_error));
    return out;
  }

  // inboxTabs is shared with the Requests screen: Messages, Requests with
  // the held badge, and the Unread filter.
  V.inboxTabs = (active) => {
    var unread = filters.status === 'unread';
    return h('div', { class: 'pilltabs' },
      h('a', { href: '#/inbox', class: active === 'messages' && !unread ? 'active' : '', onClick: (ev) => { ev.preventDefault(); filters.status = ''; V.go('#/inbox'); } }, 'Messages'),
      h('a', { href: '#/inbox/requests', class: active === 'requests' ? 'active' : '' }, 'Requests',
        V.state.requestsCount ? h('span', { class: 'badge' }, String(V.state.requestsCount)) : null),
      B({ class: active === 'messages' && unread ? 'active' : '', onClick: () => { filters.status = unread ? '' : 'unread'; V.go('#/inbox'); } }, 'Unread'));
  };

  // messageRow is shared with the identity Messages tab.
  V.messageRow = (m, selected, onClick) => {
    var who = m.direction === 'out' ? 'To ' + (m.contact ? (m.contact.name || m.contact.address) : '') : (m.contact ? (m.contact.name || m.contact.address) : (m.channel === 'system' ? 'veil' : ''));
    return B({ class: 'msg' + (m.read ? '' : ' unread') + (selected ? ' selected' : ''), onClick: onClick },
      h('div', { class: 'line1' }, m.identity_label ? h('span', { class: 'chip-id' }, m.identity_label) : null, h('span', { class: 'who' }, who), h('span', { class: 'age' }, V.fmtAgo(m.received_at))),
      h('div', { class: 'subject' }, m.subject || '(no subject)'),
      h('div', { class: 'line3' }, h('span', { class: 'snippet' }, m.snippet || ''), m.has_attachments ? h('span', { class: 'pill grey', title: 'Has attachments' }, 'att') : null, statusPill(m)));
  };

  V.views.inbox = {
    render: function (root, params) {
      var self = this;
      this.selectedId = params.id || '';
      // The composer is the one gradient button while composing, so the
      // header button steps back to the plain style there.
      root.appendChild(h('div', { class: 'page-head' }, h('div', null, h('h1', null, 'Inbox'), V.inboxTabs('messages')),
        B({ class: params.compose ? '' : 'primary', disabled: !!params.compose, onClick: () => { V.go('#/inbox/compose'); } }, 'Compose as alias')));
      this.layout = h('div', { class: 'inbox' + (this.selectedId || params.compose ? ' show-detail' : '') });
      this.listPane = h('div', { class: 'msglist-pane' });
      this.detail = h('div', { class: 'msg-detail' });
      this.layout.appendChild(this.listPane);
      this.layout.appendChild(this.detail);
      root.appendChild(this.layout);
      this.listPane.appendChild(V.spinner());
      // The filter dropdown needs one page of {id, label}: apiAll stops
      // after the first page of 200 instead of walking a large vault for
      // a select box.
      var p = V.apiAll('/v1/identities', 200).catch(() => []).then((ids) => {
        self.identities = ids;
        self.drawFilters();
        return self.loadList();
      });
      if (params.compose) this.drawCompose();
      else if (this.selectedId) this.openMessage(this.selectedId);
      else this.detail.appendChild(h('div', { class: 'card' }, V.emptyState('Select a message.')));
      return p;
    },

    drawFilters: function () {
      var self = this;
      var ident = V.select({ 'aria-label': 'Identity', onChange: () => { filters.identity_id = ident.value; self.loadList(); } },
        [['', 'All identities']].concat(this.identities.filter((i) => i.alias).map((i) => [i.id, i.label || i.alias.address])), filters.identity_id);
      var channel = V.select({ 'aria-label': 'Channel', onChange: () => { filters.channel = channel.value; self.loadList(); } }, [['', 'All channels'], ['email', 'Email'], ['system', 'System']], filters.channel);
      var status = V.select({ 'aria-label': 'State', onChange: () => { filters.status = status.value; self.loadList(); } }, [['', 'Any state'], ['held', 'Held'], ['unread', 'Unread']], filters.status);
      var search = h('input', { type: 'search', placeholder: 'Search subject or sender', value: filters.q, 'aria-label': 'Search messages', onInput: V.debounce(() => { filters.q = search.value; self.loadList(); }, 300) });
      this.filterBar = h('div', { class: 'toolbar' }, h('label', { class: 'search' }, V.icon('search'), search, h('span', { class: 'kbd', 'aria-hidden': 'true' }, '/')), ident, channel, status);
      this.list = h('div', { class: 'msglist' });
      V.clear(this.listPane);
      this.listPane.appendChild(this.filterBar);
      this.listPane.appendChild(this.list);
    },

    loadList: function () {
      var self = this;
      var q = { identity_id: filters.identity_id, channel: filters.channel, q: filters.q, limit: 100 };
      if (filters.status === 'held') q.status = 'held';
      if (filters.status === 'unread') q.unread = 1;
      V.clear(this.list);
      this.list.appendChild(V.spinner());
      return V.api('GET', '/v1/messages' + V.qs(q)).then((res) => {
        self.items = (res && res.items) || [];
        self.nextCursor = res && res.next_cursor;
        self.drawList();
      }, (e) => { V.clear(self.list); self.list.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    },

    drawList: function () {
      var self = this;
      V.clear(this.list);
      if (!this.items.length) { this.list.appendChild(h('div', { class: 'card' }, V.emptyState('No messages.'))); return; }
      this.items.forEach((m) => {
        self.list.appendChild(V.messageRow(m, m.id === self.selectedId, () => { V.go('#/inbox/' + m.id); }));
      });
      if (this.nextCursor) {
        this.list.appendChild(B({ class: 'small', onClick: () => {
          V.api('GET', '/v1/messages' + V.qs({ identity_id: filters.identity_id, channel: filters.channel, q: filters.q, limit: 100, cursor: self.nextCursor })).then((res) => {
            self.items = self.items.concat((res && res.items) || []);
            self.nextCursor = res && res.next_cursor;
            self.drawList();
          });
        } }, 'Load more'));
      }
    },

    // viewToken fetches (and caches for 9 minutes) the token for /view/{id}.
    viewToken: function (id) {
      var self = this;
      if (this.token && this.token.id === id && this.token.at > Date.now() - 9 * 60000) return Promise.resolve(this.token.t);
      return V.api('GET', '/v1/messages/' + id + '/view-token').then((r) => {
        self.token = { id: id, t: r.token, at: Date.now() };
        return r.token;
      });
    },

    openMessage: function (id) {
      var self = this;
      V.clear(this.detail);
      this.detail.appendChild(V.spinner());
      return V.api('GET', '/v1/messages/' + id).then((m) => {
        self.msg = m;
        self.drawDetail(m);
        if (!m.read) {
          V.api('PATCH', '/v1/messages/' + id, { read: true }).then(() => {
            m.read = true;
            var row = (self.items || []).filter((x) => x.id === id)[0];
            if (row) { row.read = true; self.drawList(); }
            V.refreshRequestsBadge();
          }, () => { });
        }
      }, (e) => { V.clear(self.detail); self.detail.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    },

    drawDetail: function (m) {
      var self = this;
      var d = V.clear(this.detail);
      var card = h('div', { class: 'card' });
      card.appendChild(h('div', { class: 'detail-head' },
        h('div', { class: 'row grow' }, B({ class: 'small back', onClick: () => { V.go('#/inbox'); } }, 'Back'), h('h2', { class: 'break' }, m.subject || '(no subject)')),
        h('div', { class: 'row' },
          B({ class: 'small', onClick: () => {
            V.api('PATCH', '/v1/messages/' + m.id, { read: !m.read }).then(V.done());
          } }, m.read ? 'Mark unread' : 'Mark read'),
          B({ class: 'small', onClick: () => {
            V.api('GET', '/v1/messages/' + m.id + '/raw').then((blob) => {
              V.download((m.subject || 'message').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 60) + '.eml', blob);
            }, V.fail);
          } }, 'Raw'),
          B({ class: 'small danger', onClick: () => {
            V.confirm('Delete this message?', 'Delete message', 'Delete').then((ok) => {
              if (!ok) return;
              V.api('DELETE', '/v1/messages/' + m.id).then(() => { V.toast('Deleted'); V.go('#/inbox'); }, V.fail);
            });
          } }, 'Delete'))));
      var hd = m.headers || {};
      card.appendChild(h('div', { class: 'headers' },
        h('b', null, 'From'), h('span', { class: 'break' }, hd.from || (m.contact ? m.contact.address : '')),
        h('b', null, 'To'), h('span', { class: 'break' }, h('span', { class: 'mono' }, hd.to || m.alias_address || ''), m.identity_label ? h('span', { class: 'muted' }, ' (' + m.identity_label + ')') : null),
        hd.cc ? [h('b', null, 'Cc'), h('span', { class: 'break' }, hd.cc)] : null,
        hd.reply_to ? [h('b', null, 'Reply-To'), h('span', { class: 'break' }, hd.reply_to)] : null,
        h('b', null, 'Date'), h('span', null, hd.date || V.fmtTime(m.received_at)),
        h('b', null, 'Checks'), h('div', { class: 'checks' }, checkPills(m))));

      // Body: text by default, Show HTML opens the sandboxed iframe.
      var body = h('div', { class: 'body-sep' });
      var text = h('pre', null, m.text || (m.has_html ? '(no text part, use Show HTML)' : '(empty message)'));
      var frameWrap = h('div', { class: 'hidden' });
      var showHtml = B({ class: 'small', onClick: () => {
        self.viewToken(m.id).then((t) => {
          V.clear(frameWrap);
          var frame = h('iframe', { class: 'mailframe', sandbox: '', referrerpolicy: 'no-referrer', title: 'Message HTML', src: '/view/' + m.id + '?t=' + encodeURIComponent(t) });
          var remote = B({ class: 'small', onClick: () => {
            frame.src = '/view/' + m.id + '?t=' + encodeURIComponent(t) + '&remote=1';
            remote.disabled = true;
          } }, 'Load remote images');
          var showText = B({ class: 'small', onClick: () => { frameWrap.classList.add('hidden'); text.classList.remove('hidden'); showHtml.classList.remove('hidden'); } }, 'Show text');
          frameWrap.appendChild(h('div', { class: 'row' }, remote, showText, h('span', { class: 'help' }, 'Scripts cannot run and nothing loads from the network until you allow images.')));
          frameWrap.appendChild(frame);
          frameWrap.classList.remove('hidden');
          text.classList.add('hidden');
          showHtml.classList.add('hidden');
        }, V.fail);
      } }, 'Show HTML');
      if (m.has_html) body.appendChild(h('div', { class: 'row' }, showHtml));
      body.appendChild(text);
      body.appendChild(frameWrap);
      if (m.attachments && m.attachments.length) {
        var ul = h('ul', { class: 'attachments' });
        m.attachments.forEach((a) => {
          ul.appendChild(h('li', null, B({ class: 'link', onClick: () => {
            self.viewToken(m.id).then((t) => {
              var link = h('a', { href: '/view/' + m.id + '/att/' + a.n + '?t=' + encodeURIComponent(t), download: a.name || ('attachment-' + a.n) });
              document.body.appendChild(link); link.click(); document.body.removeChild(link);
            }, V.fail);
          } }, a.name || ('attachment ' + a.n)), ' ', h('span', { class: 'muted' }, a.content_type + ', ' + V.fmtBytes(a.size))));
        });
        body.appendChild(h('div', { class: 'body-sep' }, h('div', { class: 'card-label' }, 'Attachments'), ul));
      }
      card.appendChild(body);

      // Forward now for held or stored mail, with the approve checkbox.
      if (m.status === 'held' || m.status === 'stored') {
        var approve = h('input', { type: 'checkbox', checked: m.status === 'held' });
        card.appendChild(h('div', { class: 'warn-strip' }, V.icon('warn'),
          h('span', null, m.status === 'held' ? 'This mail is held: the sender is not approved for this alias.' : 'Forwarding is off for this alias, so this mail stayed here.'),
          h('label', null, approve, 'Also approve this sender'),
          B({ class: 'small', onClick: () => {
            V.api('POST', '/v1/messages/' + m.id + '/release', { approve_contact: approve.checked }).then(V.done('Forwarding now'), V.fail);
          } }, 'Forward now')));
      }
      d.appendChild(card);

      // Reply for inbound mail from a contact.
      if (m.direction === 'in' && m.contact && m.channel === 'email') {
        var ta = h('textarea', { placeholder: 'Write your reply' });
        // Plain button: Compose as alias in the header is this screen's one
        // gradient (docs/DESIGN.md, once per screen).
        var send = B({ onClick: () => {
          if (!ta.value.trim()) { V.toast('Write something first'); return; }
          send.disabled = true;
          V.api('POST', '/v1/messages/' + m.id + '/reply', { text: ta.value }).then(() => {
            V.toast('Reply queued from ' + m.alias_address);
            ta.value = '';
            send.disabled = false;
          }, (e) => { send.disabled = false; V.toast(V.errorMessage(e), 'error'); });
        } }, 'Send as alias');
        d.appendChild(h('div', { class: 'card composer' },
          h('label', null, 'Reply to ' + (m.contact.name || m.contact.address), ta),
          h('div', { class: 'foot' }, h('span', { class: 'help' }, 'Sent from ', h('span', { class: 'mono' }, m.alias_address || 'the alias'), '. Your real address is never revealed.'), send)));
      }
    },

    drawCompose: function () {
      var self = this;
      var d = V.clear(this.detail);
      d.appendChild(V.spinner());
      V.apiAll('/v1/aliases?status=active').then((aliases) => {
        V.clear(d);
        if (!aliases.length) { d.appendChild(h('div', { class: 'card' }, V.emptyState('No active alias to send from. Create an identity with an email alias first.'))); return; }
        var labels = {};
        (self.identities || []).forEach((i) => { labels[i.id] = i.label; });
        var from = V.select(null, aliases.map((a) => [a.id, a.address + (labels[a.identity_id] ? ' (' + labels[a.identity_id] + ')' : '')]), aliases[0].id);
        var to = h('input', { type: 'text', placeholder: 'one@example.com, two@example.com', required: true });
        var cc = h('input', { type: 'text', placeholder: 'Optional' });
        var subject = h('input', { type: 'text' });
        var body = h('textarea', { placeholder: 'Message' });
        var files = h('input', { type: 'file', multiple: true });
        var err = h('div', { class: 'error' });
        var send = h('button', { type: 'submit', class: 'primary' }, 'Send as alias');
        function split(v) { return v.split(/[,;\s]+/).map((s) => s.trim()).filter(Boolean); }
        function readFiles() {
          var list = Array.prototype.slice.call(files.files || []);
          return Promise.all(list.map((f) => {
            return new Promise((resolve, reject) => {
              var r = new FileReader();
              r.onload = () => { resolve({ name: f.name, content_type: f.type || 'application/octet-stream', base64: String(r.result).split(',')[1] || '' }); };
              r.onerror = () => { reject(new Error('Could not read ' + f.name)); };
              r.readAsDataURL(f);
            });
          }));
        }
        var form = h('form', { onSubmit: (ev) => {
          ev.preventDefault();
          err.textContent = '';
          var tos = split(to.value);
          if (!tos.length) { err.textContent = 'Add at least one recipient.'; return; }
          if (tos.length + split(cc.value).length > 10) { err.textContent = 'At most 10 recipients.'; return; }
          send.disabled = true;
          readFiles().then((atts) => {
            var total = atts.reduce((n, a) => n + a.base64.length * 0.75, 0);
            if (total > 25 * 1024 * 1024) throw new Error('Attachments exceed 25 MiB.');
            return V.api('POST', '/v1/messages/send', { alias_id: from.value, to: tos, cc: split(cc.value), subject: subject.value, text: body.value, attachments: atts });
          }).then(() => {
            V.toast('Message queued');
            V.go('#/inbox');
          }, (e) => { send.disabled = false; err.textContent = V.errorMessage(e); });
        } },
          V.field('From alias', from),
          V.field('To', to),
          V.field('Cc', cc),
          V.field('Subject', subject),
          V.field('Body', body),
          V.field('Attachments', files, 'Up to 25 MiB in total.'),
          err,
          h('div', { class: 'row between' }, B({ class: 'back', onClick: () => { V.go('#/inbox'); } }, 'Back'), h('span', { class: 'help grow' }, 'Sent from the alias. Your real address is never revealed.'), send));
        d.appendChild(h('div', { class: 'card composer' }, h('h2', null, 'Compose'), form));
      }, (e) => { V.clear(d); d.appendChild(h('div', { class: 'error' }, V.errorMessage(e))); });
    }
  };
})();
