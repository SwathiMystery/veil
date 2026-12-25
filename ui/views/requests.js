/* Requests: pending contacts grouped by alias with held count, latest
   subject and time; Approve and Block. Lives as a tab inside Inbox. */
(() => {
  'use strict';
  var V = window.Veil, h = V.h, B = V.btn;

  V.inboxTabs = (active) => {
    return h('div', { class: 'tabs' },
      h('a', { href: '#/inbox', class: active === 'messages' ? 'active' : '' }, 'Messages'),
      h('a', { href: '#/inbox/requests', class: active === 'requests' ? 'active' : '' }, 'Requests',
        V.state.requestsCount ? h('span', { class: 'badge' }, String(V.state.requestsCount)) : null));
  };

  V.views.requests = {
    render: function (root) {
      root.appendChild(h('div', { class: 'page-head' }, h('h1', null, 'Inbox')));
      root.appendChild(V.inboxTabs('requests'));
      var wrap = h('div', null, V.spinner());
      root.appendChild(wrap);
      root.appendChild(h('p', { class: 'help' }, 'Locked aliases drop unknown senders without a request. Aliases with the approval policy hold mail from new senders here for 7 days.'));
      return V.api('GET', '/v1/requests').then((list) => {
        V.state.requestsCount = list.length;
        V.refreshRequestsBadge();
        V.clear(wrap);
        if (!list.length) { wrap.appendChild(V.emptyState('No pending requests.')); return; }
        var groups = {};
        var order = [];
        var labels = {};
        list.forEach((r) => {
          var key = r.alias_address || aliasFromReverse(r.contact) || 'Alias';
          if (!groups[key]) { groups[key] = []; order.push(key); }
          if (r.identity_label) labels[key] = r.identity_label;
          groups[key].push(r);
        });
        order.forEach((key) => {
          var card = h('div', { class: 'card' }, h('h3', { class: 'mono' }, key, labels[key] ? h('span', { class: 'muted small' }, ' ' + labels[key]) : null));
          groups[key].forEach((r) => {
            var c = r.contact;
            card.appendChild(h('div', { class: 'field-row' },
              h('div', null, h('div', { class: 'break' }, c.name ? c.name + ' <' + c.address + '>' : c.address),
                h('div', { class: 'small muted' }, V.plural(r.held_count, 'held message') + (r.latest_at ? ', latest ' + V.fmtAgo(r.latest_at) : ''))),
              h('div', { class: 'break' }, r.latest_subject || h('span', { class: 'muted' }, V.state.session && V.state.session.locked ? 'Subject hidden while locked' : '(no subject)')),
              h('div', { class: 'ops' },
                B({ class: 'small primary', onClick: () => {
                  V.api('POST', '/v1/requests/' + c.id + '/approve').then(V.done('Approved and forwarded'), V.fail);
                } }, 'Approve'),
                B({ class: 'small danger', onClick: () => {
                  V.api('POST', '/v1/requests/' + c.id + '/block').then(V.done('Blocked, held mail discarded'), V.fail);
                } }, 'Block'))));
          });
          wrap.appendChild(card);
        });
      });
    }
  };

  // aliasFromReverse falls back to the reverse alias domain when the server
  // does not name the alias on a request row.
  function aliasFromReverse(c) {
    if (!c || !c.reverse_alias) return '';
    var at = c.reverse_alias.indexOf('@');
    return at > 0 ? 'Alias on ' + c.reverse_alias.slice(at + 1) : '';
  }
})();
